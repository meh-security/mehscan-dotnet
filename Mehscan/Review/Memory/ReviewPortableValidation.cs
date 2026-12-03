using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Unicode;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static void ValidateCaseRecords(string root, LocalSnapshot snapshot, JsonObject records, JsonArray history, string stream, string? deployment)
    {
        Require(records.All(p => CaseTables.Any(t => t.Section == p.Key)) &&
            CaseTables.All(t => records[t.Section] is JsonArray || t.Scoped && !records.ContainsKey(t.Section)), "Invalid case record families");
        foreach (var table in CaseTables)
        {
            if (records[table.Section] is not JsonArray entries) continue;
            Require(!table.Scoped || entries.Count > 0, "An optional case record family must contain records");
            foreach (var row in entries)
            {
                Require(row is JsonObject fields && fields.Count == table.Fields.Length && table.Fields.All(f => fields.ContainsKey(f.Name)), "Invalid case record fields");
                foreach (var field in table.Fields)
                {
                    var value = row![field.Name];
                    Require(field.Format switch
                    {
                        CaseValue.Count => value is JsonValue n && n.TryGetValue<ulong>(out var count) && count <= long.MaxValue,
                        CaseValue.Json => value is JsonObject,
                        CaseValue.NullableText => value == null || value is JsonValue s && s.TryGetValue<string>(out _),
                        _ => value is JsonValue text && text.TryGetValue<string>(out _)
                    }, $"Invalid case record field '{field.Name}'");
                }
            }
        }

        var origins = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var row in Objects(records["sarif"]))
        {
            string digest = Str(row["sha256"])!;
            var projected = ProjectSarif(CaseArtifact(row), snapshot, new IntakeSources(root, snapshot));
            var leads = projected["leads"]!.AsArray();
            Require((ulong)leads.Count == Num(row["result_count"]) && origins.TryAdd(digest, leads.Select(l => Str(l!["origin_id"])!).ToHashSet(StringComparer.Ordinal)),
                "Invalid or duplicate archived SARIF artifact");
        }
        foreach (var row in Objects(records["lead_matches"]))
        {
            string digest = Str(row["artifact_sha256"])!;
            var match = row["receipt_json"]!;
            Require(origins.TryGetValue(digest, out var known) && JsonNode.DeepEquals(row["artifact_sha256"], match["artifact_sha256"]) &&
                JsonNode.DeepEquals(row["source_fingerprint"], match["source_fingerprint"]) && JsonNode.DeepEquals(row["batch_id"], match["batch_id"]) &&
                match["matches"] is JsonArray children && children.Count > 0 && children.All(c => c is JsonObject && known.Contains(Str(c["origin_id"]) ?? "")),
                "Lead match refers to missing or different origins");
        }
        ValidateArchivedFeedback(snapshot.RepositoryId, records, history, stream, deployment);

        var artifacts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var row in Objects(records["deployment_artifacts"]))
        {
            byte[] bytes = CaseArtifact(row);
            Require(Utf8.IsValid(bytes) && !bytes.Contains((byte)0) && artifacts.TryAdd(Str(row["sha256"])!, TextLines(bytes)), "Invalid or duplicate deployment artifact");
        }
        var sourceRanges = new Dictionary<(string Digest, ulong? First, ulong? Last), HashSet<string>>();
        var models = new Dictionary<(string Id, string Revision), JsonObject>();
        var modelDigests = new Dictionary<(string Id, string Revision), string>();
        foreach (var row in Objects(records["models"]))
        {
            using var model = ParseIntake(CaseArtifact(row));
            var draft = model.RootElement;
            ValidateThreatModel(draft, Str(snapshot.Repository["repository_key"])!);
            string id = Text(draft, "model_id"), revision = Text(draft, "revision");
            Require(id == Str(row["model_id"]) && revision == Str(row["revision"]) && ModelNullableText(draft, "parent_revision") == Str(row["parent_revision"]) &&
                models.TryAdd((id, revision), JsonObject.Create(draft.Clone())!), "Invalid or duplicate archived model revision");
            modelDigests.Add((id, revision), Str(row["sha256"])!);
            foreach (var evidence in Array(draft, "evidence"))
            {
                Require(RelativeArtifactPath(Text(evidence, "path")), "Archived model cites an invalid path");
                if (evidence.TryGetProperty("withdrawn", out var withdrawn) && withdrawn.GetBoolean()) continue;
                string digest = Text(evidence, "sha256");
                ulong last = Number(evidence, "last_line");
                if (Text(evidence, "artifact") == "deployment")
                    Require(artifacts.TryGetValue(digest, out int lines) && last <= (ulong)lines, "Model refers to missing deployment evidence");
                else
                {
                    var range = (digest, (ulong?)Number(evidence, "first_line"), (ulong?)last);
                    if (!sourceRanges.TryGetValue(range, out var paths)) sourceRanges.Add(range, paths = new(StringComparer.Ordinal));
                    paths.Add(Text(evidence, "path"));
                }
            }
        }
        foreach (var checkpoint in Objects(history).SelectMany(h => Objects(h["attempts"])).SelectMany(a => Objects(a["model_checkpoints"])))
            Require(modelDigests.TryGetValue((Str(checkpoint["model_id"]) ?? "", Str(checkpoint["revision"]) ?? ""), out string? digest) &&
                digest == Str(checkpoint["artifact_sha256"]), "Native checkpoint refers to a missing or different model revision");
        var currentSource = new IntakeSources(root, snapshot);
        foreach (var proof in Objects(records["source_ranges"]))
        {
            string hash = Str(proof["file_sha256"])!, range = Str(proof["range_sha256"])!;
            ulong first = Num(proof["first_line"])!.Value, last = Num(proof["last_line"])!.Value;
            Require(ValidPublishedHash(range) && sourceRanges.TryGetValue((hash, first, last), out _), "Source range proof refers to missing model evidence");
            var paths = sourceRanges[(hash, first, last)];
            if (paths.FirstOrDefault(path => Str(snapshot.Files[path]) == hash) is {} available)
                Require(currentSource.RangeDigest(available, checked((int)first), checked((int)last)) == range, "Source range proof differs from the matching file");
        }
        var checkIds = new HashSet<(string Model, string Check, string Revision)>();
        foreach (var chain in Objects(records["models"]).GroupBy(r => Str(r["model_id"])!, StringComparer.Ordinal))
        {
            JsonElement? parent = null;
            foreach (var row in CaseChain(chain, "revision", r => Str(r["parent_revision"])))
            {
                using var current = ParseIntake(CaseArtifact(row));
                foreach (var check in NewCheckRevisions(parent, current.RootElement))
                    Require(checkIds.Add((chain.Key, Text(check, "id"), Text(check, "revision"))), "Duplicate check revision in model history");
                parent = current.RootElement.Clone();
            }
        }
        foreach (var row in Objects(records["check_revisions"]))
            Require(checkIds.Remove((Str(row["model_id"])!, Str(row["check_id"])!, Str(row["revision"])!)), "Unknown or duplicate model check revision");
        Require(checkIds.Count == 0, "Model check revisions are missing from the archive");

        var decisionHeads = new Dictionary<(string Model, string Check, string Scope), string>();
        foreach (var row in Objects(records["model_decisions"]))
        {
            var decision = row["receipt_json"]!;
            string model = Str(row["model_id"])!, check = Str(row["check_id"])!, scope = Str(row["deployment"])!, id = Str(row["decision_id"])!;
            Require(ValidPublishedHash(id) && id == Str(decision["decision_id"]) && model == Str(decision["model_id"]) && check == Str(decision["check_id"]) &&
                scope == (Str(decision["deployment"]) ?? "") && SettledModelStatus(Str(decision["status"]) ?? "") &&
                decisionHeads.GetValueOrDefault((model, check, scope)) == Str(decision["parent_decision_id"]), "Invalid model decision lineage or scope");
            Require(models.TryGetValue((model, Str(decision["model_revision"]) ?? ""), out var saved), "Decision refers to a missing model revision");
            var requirement = Objects(saved!["checks"]).FirstOrDefault(c => Str(c["id"]) == check && Str(c["revision"]) == Str(decision["check_revision"]));
            Require(requirement != null, "Decision refers to a missing requirement revision");
            var (basis, _, proof) = ModelBasis(saved, requirement!, Str(decision["deployment"]));
            Require(basis == Str(decision["basis_id"]), "Decision refers to different requirement evidence");
            var offered = decision["evidence"] as JsonArray;
            Require(offered != null && offered.Count == proof.Length && proof.Zip(offered).All(p => p.Second is JsonObject item &&
                p.First.All(field => JsonNode.DeepEquals(field.Value, item[field.Key]))), "Archived decision has different deciding evidence");
            decisionHeads[(model, check, scope)] = id;
        }

        foreach (var chain in Objects(records["knowledge"]).GroupBy(r => Str(r["item_id"])!, StringComparer.Ordinal))
        {
            foreach (var row in CaseChain(chain, "revision_id", r => Str(r["revision_json"]!["parent_revision"])))
            {
                var item = row["revision_json"]!.AsObject();
                string? id = Str(item["revision_id"]);
                var unsigned = item.DeepClone().AsObject();
                unsigned["revision_id"] = "";
                Require(chain.Key == Str(item["item_id"]) && id == Str(row["revision_id"]) && id == MemoryHash("review-knowledge-revision/v1", unsigned) &&
                    item["scope"] is JsonObject && item["source_sha256"] is JsonObject hashes && hashes.All(p => RelativeArtifactPath(p.Key) && ValidPublishedHash(Str(p.Value))),
                    "Invalid archived knowledge revision");
            }
        }
    }

    private static IEnumerable<JsonObject> CaseChain(IEnumerable<JsonObject> entries, string key, Func<JsonObject, string?> parent)
    {
        var rows = entries.ToArray();
        var next = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (var row in rows)
            Require(Num(row["is_head"]) is 0 or 1 && !string.IsNullOrEmpty(Str(row[key])) && next.TryAdd(parent(row) ?? "", row),
                "Archived revisions have conflicting parents");
        string version = "";
        int seen = 0;
        while (next.Remove(version, out var record))
        {
            version = Str(record[key])!;
            Require((Num(record["is_head"]) == 1) == (++seen == rows.Length), "Archived revision head is inconsistent");
            yield return record;
        }
        Require(seen == rows.Length, "Archived revisions have missing parents");
    }

    private static byte[] CaseArtifact(JsonObject row)
    {
        string data = Str(row["original"])!;
        byte[] bytes;
        try { bytes = Convert.FromBase64String(data); }
        catch (FormatException e) { throw new InvalidDataException("Invalid case artifact encoding", e); }
        Require(bytes.Length <= MaxIntakeBytes && Sha256(bytes) == Str(row["sha256"]), "Case artifact does not match its digest");
        return bytes;
    }
}
