using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private const string FeedbackTable = "review_detection_feedback";

    internal static JsonObject DetectionFeedback(string projectRun, string? input)
    {
        var project = ProjectReceipt.Resolve(projectRun);
        Require(Str(project["memory"]?["reason"]) != "temporary_mode", "Detection feedback requires persistent review memory");
        string root = BoundRoot(Str(project["source_root"])!);
        var cache = BoundProjectInventory(root, Str(project["inventory"])!, out string fingerprint);
        Require(Str(project["inventory_fingerprint"]) == fingerprint, "Detection feedback inventory differs from its project receipt");
        var snapshot = CaptureSources(root, cache, fingerprint);
        string stream = Str(project["stream"])!;
        string? store = Str(project["memory_store"]), deployment = Str(project["deployment"]);
        if (input != null) ProjectReceipt.Outside(root, Path.GetFullPath(input));
        using var draft = input == null ? null : ParseIntake(ReadIntakeBytes(input, "Detection feedback input", 32 * 1024));
        if (draft != null)
        {
            ValidateFeedbackRequest(draft.RootElement, snapshot.Source);
            Require(Text(Field(draft.RootElement, "verification"), "before_catalog_revision") == CatalogPack.Current.Revision,
                "The verified baseline catalog differs from this project's catalog");
            if (Text(draft.RootElement, "stage") == "selection")
            {
                string target = Text(draft.RootElement, "target_id");
                var scan = cache["scan"]!;
                Require(!target.StartsWith("ev-model-", StringComparison.Ordinal) &&
                    Objects(scan["evidence"]).Concat(Objects(scan["security_paths"])).Any(s => Str(s["id"]) == target),
                    "Selection feedback requires actual native evidence or a path in this project");
            }
        }

        using var guard = LockKnowledgeStore(root, snapshot.Repository, ref store);
        CheckStore(root, store!);
        var rows = new JsonArray();
        if (draft == null && !File.Exists(store)) return new() { ["feedback"] = rows };
        Require(File.Exists(store), "Detection feedback requires an admitted lead match");
        try
        {
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = store, Pooling = false, ForeignKeys = true,
                Mode = draft == null ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWrite
            }.ToString());
            db.Open();
            using var tx = db.BeginTransaction(deferred: draft == null);
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            SharingBinding(cmd, snapshot.Repository);
            if (draft == null)
            {
                if (HasMemoryTable(cmd, FeedbackTable))
                {
                    Bind(cmd, "SELECT receipt_json FROM review_detection_feedback WHERE repository_id=$p0 AND stream=$p1 AND deployment=$p2 ORDER BY feedback_id",
                        snapshot.RepositoryId, stream, deployment ?? "");
                    using var reader = cmd.ExecuteReader();
                    while (reader.Read()) rows.Add(JsonNode.Parse(reader.GetString(0)));
                }
                return new() { ["feedback"] = rows };
            }

            string matchId = Text(draft.RootElement, "match_id");
            var matches = ReadLeadReceipts(cmd, snapshot, stream, deployment).SelectMany(r => Objects(r["matches"]));
            var match = matches.SingleOrDefault(m => Str(m["match_id"]) == matchId);
            Require(match != null && match["scope"] is JsonObject, "Detection feedback requires a verified lead match in this source and scope");
            string artifact = Str(match!["artifact_sha256"])!;
            var leads = ListLeadArtifacts(cmd, snapshot, new IntakeSources(root, snapshot), artifact);
            Require(Objects(leads["leads"]).Any(l => Str(l["origin_id"]) == Str(match["origin_id"]) &&
                Objects(l["location_bindings"]).Any(b => JsonNode.DeepEquals(b, match["scope"]))),
                "Detection feedback citation no longer binds to the original lead");
            var history = ReadCaseHistory(cmd, snapshot.RepositoryId, stream, deployment)?["review_history"]?.DeepClone().AsArray() ?? [];
            string journal = Str(project["state_store"])!;
            if (File.Exists(Path.Combine(journal, "transactions.jsonl")))
            {
                string key = StateStreamKey(Str(snapshot.Repository["repository_key"])!, stream);
                history.Add((JsonNode)Journal(journal, key, false, project: state => state.PortableHistory(key)));
            }

            var receipt = new JsonObject
            {
                ["source_fingerprint"] = snapshot.Source, ["stream"] = stream, ["deployment"] = deployment,
                ["artifact_sha256"] = artifact, ["origin_id"] = Copy(match["origin_id"]), ["scope"] = Copy(match["scope"]),
                ["request"] = JsonObject.Create(draft.RootElement.Clone())
            };
            ValidateFeedbackDecision(receipt, match, history);
            string id = FeedbackIdentity(snapshot.RepositoryId, receipt);
            receipt["feedback_id"] = id;
            InstallMemorySql(cmd, "feedback");
            int added = Execute(cmd, "INSERT INTO review_detection_feedback VALUES ($p0,$p1,$p2,$p3,$p4) ON CONFLICT DO NOTHING",
                snapshot.RepositoryId, stream, deployment ?? "", id, WireJson(receipt));
            tx.Commit();
            return new() { ["feedback"] = receipt, ["replayed"] = added == 0 };
        }
        catch (SqliteException e) { throw new InvalidDataException($"Local detection feedback database: {e.Message}", e); }
    }

    private static string FeedbackIdentity(string repository, JsonObject receipt)
    {
        var content = receipt.DeepClone().AsObject();
        content.Remove("feedback_id");
        return MemoryHash("review-detection-feedback/v1", repository, content);
    }

    private static void ValidateArchivedFeedback(string repository, JsonObject records, JsonArray history, string stream, string? deployment)
    {
        if (records["detection_feedback"] == null) return;
        var matches = Objects(records["lead_matches"]).Where(r => Str(r["stream"]) == stream && Str(r["receipt_json"]?["deployment"]) == deployment)
            .SelectMany(r => Objects(r["receipt_json"]?["matches"]).Select(m => (Receipt: r, Match: m)))
            .ToLookup(pair => Str(pair.Match["match_id"]), StringComparer.Ordinal);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var row in Objects(records["detection_feedback"]))
        {
            var receipt = row["receipt_json"]!.AsObject();
            using var data = ParseIntake(Encoding.UTF8.GetBytes(WireJson(receipt)));
            var feedback = data.RootElement;
            ContractFields(feedback, "source_fingerprint", "stream", "deployment", "artifact_sha256", "origin_id", "scope", "request", "feedback_id");
            string id = Text(feedback, "feedback_id"), source = Text(feedback, "source_fingerprint");
            Require(id == Str(row["feedback_id"]) && ids.Add(id) && id == FeedbackIdentity(repository, receipt) &&
                stream == Text(feedback, "stream") && stream == Str(row["stream"]) && deployment == ModelNullableText(feedback, "deployment") &&
                (deployment ?? "") == Str(row["deployment"]), "Archived feedback identity or scope differs");
            var request = Typed(feedback, "request", JsonValueKind.Object);
            ValidateFeedbackRequest(request, source);
            var candidates = matches[Text(request, "match_id")].ToArray();
            Require(candidates.Length == 1 && Str(candidates[0].Receipt["source_fingerprint"]) == source &&
                Str(candidates[0].Receipt["artifact_sha256"]) == Text(feedback, "artifact_sha256") &&
                Str(candidates[0].Match["origin_id"]) == Text(feedback, "origin_id") &&
                receipt["scope"] is JsonObject && JsonNode.DeepEquals(candidates[0].Match["scope"], receipt["scope"]),
                "Archived feedback refers to a different lead match");
            ValidateFeedbackDecision(receipt, candidates[0].Match, history);
        }
    }

    private static void ValidateFeedbackRequest(JsonElement request, string source)
    {
        ContractFields(request, "schema_version", "match_id", "decision_id", "reviewer", "stage", "target_id", "proposal_revision", "reason", "verification");
        Require(Number(request, "schema_version") == 1 && ValidPublishedHash(Text(request, "match_id")) &&
            HasHashPrefix(Text(request, "decision_id"), "mehscanDecision/v1:"), "Invalid detection feedback identity or schema version");
        string reviewer = Text(request, "reviewer"), stage = Text(request, "stage");
        ProjectReceipt.ValidateLabel(reviewer, "detection feedback reviewer");
        Require(reviewer != "mehscan:review" && stage is "operation" or "relationship" or "selection", "Expected an attributed feedback stage");
        string target = Text(request, "target_id");
        ProjectReceipt.ValidateLabel(target, "detection feedback target");
        ProjectReceipt.ValidateLabel(Text(request, "proposal_revision"), "detection feedback proposal revision");
        PlanExplanation(Text(request, "reason"));

        bool selection = stage == "selection";
        var verification = Typed(request, "verification", JsonValueKind.Object);
        ContractFields(verification, "scanner_sha256", "before_catalog_revision", "after_catalog_revision", "cases");
        string before = Text(verification, "before_catalog_revision"), after = Text(verification, "after_catalog_revision");
        Require(ValidPublishedHash(Text(verification, "scanner_sha256")) && ValidPublishedHash(before) && ValidPublishedHash(after) &&
            (before == after) == selection, "Verify selection with one catalog and detection changes with two catalog revisions");
        var roles = new HashSet<string>(StringComparer.Ordinal);
        var cases = new HashSet<string>(StringComparer.Ordinal);
        var sources = new HashSet<string>(StringComparer.Ordinal);
        foreach (var c in Array(verification, "cases"))
        {
            ContractFields(c, "id", "role", "source_fingerprint", "before", "after");
            string id = Text(c, "id"), role = Text(c, "role"), fingerprint = Text(c, "source_fingerprint");
            ProjectReceipt.ValidateLabel(id, "detection feedback case");
            Require(cases.Add(id) && roles.Add(role) && sources.Add(fingerprint) && HasHashPrefix(fingerprint, "review-sources-v1-") &&
                (role != "original" || fingerprint == source), "Verification must include distinct cases and sources and the reviewed original source");
            var (oldNative, oldWork, oldSignals) = FeedbackObservation(Typed(c, "before", JsonValueKind.Object), stage);
            var (newNative, newWork, newSignals) = FeedbackObservation(Typed(c, "after", JsonValueKind.Object), stage);
            bool valid = selection ? role == "original" && oldNative == newNative && oldWork != newWork && oldSignals.Contains(target) && oldSignals.SetEquals(newSignals)
                : role switch
                {
                    "original" or "unseen" => oldNative != newNative && oldSignals.Count < newSignals.Count && oldSignals.IsSubsetOf(newSignals),
                    "fixed" or "near_miss" => oldNative == newNative && oldWork == newWork && oldSignals.SetEquals(newSignals),
                    _ => false
                };
            Require(valid, $"Unexpected transition for verification case {id}");
        }
        Require(roles.SetEquals(selection ? ["original"] : ["original", "fixed", "near_miss", "unseen"]), "Verification is missing required comparison cases");
    }

    private static (string Native, string Work, HashSet<string> Ids) FeedbackObservation(JsonElement observation, string stage)
    {
        ContractFields(observation, "native_sha256", "review_membership_sha256", "signal_ids");
        string native = Text(observation, "native_sha256"), work = Text(observation, "review_membership_sha256");
        string[] ids = Strings(observation, "signal_ids");
        var set = ids.ToHashSet(StringComparer.Ordinal);
        Require(ValidPublishedHash(native) && ValidPublishedHash(work) && ids.Length <= 1000 &&
            ids.Length == set.Count && ids.All(id =>
                stage != "relationship" && id.StartsWith("ev-", StringComparison.Ordinal) || stage != "operation" && id.StartsWith("path-", StringComparison.Ordinal)),
            "Invalid verification hashes or signal identities");
        return (native, work, set);
    }

    private static void ValidateFeedbackDecision(JsonObject receipt, JsonObject match, JsonArray history)
    {
        string decisionId = Str(receipt["request"]!["decision_id"])!;
        string? deployment = Str(receipt["deployment"]), source = Str(receipt["source_fingerprint"]);
        Require(Str(match["review_id"]) is {} review && Str(match["subject_key"]) is {} subject &&
            Objects(history).Any(segment => segment["decisions"]?[decisionId] is {} decision &&
                Str(decision["source_fingerprint"]) == source && Str(decision["response"]?["review_id"]) == review &&
                Str(decision["identity"]?["subject_key"]) == subject && Str(decision["response"]?["decision"]) is "issue" or "not_issue" &&
                Objects(segment["attempts"]).Any(a => Str(a["status"]) == "finished" && Str(a["binding"]?["source_fingerprint"]) == source &&
                    Str(a["binding"]?["deployment"]) == deployment && Words(a, "admissions").Contains(decisionId))),
            "Detection feedback requires a finished decision for the same matched review, source and deployment");
    }
}
