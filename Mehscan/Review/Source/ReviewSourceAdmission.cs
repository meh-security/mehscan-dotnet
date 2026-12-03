using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject AdmitSourceQuestions(string root, string output, JsonObject cache, string fingerprint, JsonObject[] inspected,
        JsonObject[] proposals, List<JsonObject> evidence, bool replayOutput = false)
    {
        var files = new Repository(root).Discover().ToDictionary(f => f.Relative, StringComparer.Ordinal);
        var entries = Objects(cache["entries"]).ToList();
        var scan = cache["scan"]!;
        var observations = scan["evidence"]!.AsArray();
        var known = Objects(observations).Select(e => Str(e["id"])!).ToHashSet(StringComparer.Ordinal);
        var questions = cache["source_inputs"]?["questions"]?.DeepClone().AsArray() ?? new JsonArray();
        var binding = new JsonObject { ["prepared_inventory"] = Str(cache["source_inputs"]?["prepared_inventory"]) ?? fingerprint,
            ["source_fingerprint"] = Copy(cache["source_fingerprint"]), ["questions"] = questions };
        var extra = Objects(cache["source_inputs"]?["additional_sources"]).Concat(inspected)
            .Where(w => !files.TryGetValue(Str(w["path"])!, out var file) || !Repository.IsReviewText(file))
            .GroupBy(w => (Path: Str(w["path"])!, First: (ulong)w["start_line"]!, Last: (ulong)w["end_line"]!))
            .OrderBy(g => g.Key.Path, ChangedSnapshot.PathOrder).ThenBy(g => g.Key.First).ThenBy(g => g.Key.Last).Select(g => g.Last().DeepClone()).ToArray();
        if (extra.Length > 0) binding["additional_sources"] = new JsonArray(extra);
        var mapping = new JsonObject();
        if (scan["coverage"]!["languages"]!.AsObject().All(l => l.Key == "csharp"))
        {
            foreach (var (q, e) in proposals.Zip(evidence))
            {
                string id = Str(e["id"])!;
                mapping[Str(q["assignment_id"]) + ":" + Str(q["key"])] = id;
                if (known.Add(id)) { observations.Add(e.DeepClone()); questions.Add(q.DeepClone()); }
            }
            var prepared = cache["identity_catalog"]?["repository"];
            var native = SourceCatalog(root, files.Values, Str(prepared?["repository_key"]), Str(prepared?["source_repository_key"]), out var sourceFingerprint);
            Require(sourceFingerprint == Str(cache["source_fingerprint"]), "Source files changed during admission");
            var originalPage = Copy(cache["marker_admission"]);
            var current = FindingContract.ReadInventory(JsonSerializer.SerializeToElement(scan.AsObject(), OutputContext.Default.JsonObject), "ScanResult");
            BuildReviewEntries(files, current, native, cache, Flag(cache["include_review_material"]));
            cache["identity_catalog"] = native;
            cache["marker_admission"] = originalPage;
            cache["source_inputs"] = binding;
            var admitted = Objects(cache["entries"]).ToLookup(entry => Str(entry["identity"]?["anchor_id"])!);
            foreach (string key in mapping.Select(p => p.Key).ToArray())
                mapping[key] = Copy(admitted[Str(mapping[key])!].FirstOrDefault()?["review_id"]) ?? throw new InvalidDataException("Source question was not admitted to review");
            cache = FindingContract.ReadInventory(JsonSerializer.SerializeToElement(cache, OutputContext.Default.JsonObject));
            fingerprint = InventoryFingerprint(cache);
            WriteAdmittedInventory(output, root, cache, fingerprint, replayOutput);
            return new() { ["mapping"] = mapping, ["input_fingerprint"] = fingerprint, ["review_count"] = cache["entries"]!.AsArray().Count };
        }
        var indexes = new Dictionary<string, ReviewOperationIdentity>(StringComparer.Ordinal);
        var catalog = cache["identity_catalog"] ?? throw new InvalidDataException("Missing native identity catalog in the prepared inventory");
        var subjects = catalog["subjects"]!.AsObject();
        var audit = cache["admission_audit"]!;
        var currentCounts = Objects(audit["counts"]).ToList();
        var counts = currentCounts.ToDictionary(c => (Str(c["capability"])!, Str(c["disposition"])!), c => (ulong)c["count"]!);
        int added = 0;
        foreach (var (q, e) in proposals.Zip(evidence))
        {
            string id = Str(e["id"])!, path = Str(e["location"]!["path"])!, symbol = Str(e["enclosing_symbol"])!;
            string review = ObservationId(path, symbol, id);
            mapping[Str(q["assignment_id"]) + ":" + Str(q["key"])] = review;
            if (!known.Add(id)) continue;
            observations.Add(e.DeepClone());
            questions.Add(q.DeepClone());
            if (!files.TryGetValue(path, out var file)) throw new InvalidDataException("Source question was not admitted to review");
            if (!indexes.TryGetValue(path, out var index)) indexes.Add(path, index = new(file));
            var subject = QuestionSubject(index, catalog, e);
            subjects.Add(review, subject);
            var entry = new JsonObject
            {
                ["identity"] = Pick(subject, "anchor_id", "occurrence_key", "subject_key", "continuity"),
                ["review_id"] = review, ["review_kind"] = "observation", ["path"] = path, ["line"] = Copy(e["location"]!["start"]!["line"]),
                ["symbol"] = symbol, ["rule_id"] = SourceQuestionRule, ["capability"] = Copy(e["capability"]), ["cwe_candidates"] = Copy(e["cwe_candidates"]),
                ["evidence_strength"] = "operation", ["operand_facts"] = new JsonArray((JsonNode)new JsonObject { ["kind"] = "operand_boundary", ["value"] = Copy(q["question"]) })
            };
            if (MediumImpactHint(e) is {} hint) entry["value_hint"] = hint;
            entries.Add(entry);
            var key = (Str(e["capability"])!, "observation_admitted");
            counts[key] = counts.GetValueOrDefault(key) + 1;
            added++;
        }
        // Source questions carry their own enclosing symbol. They do not share an operation or displace another anchor in a prepared native inventory.
        if (added > 0)
        {
            catalog["subjects"] = new JsonObject(subjects.OrderBy(s => s.Key, ChangedSnapshot.PathOrder).Select(s => KeyValuePair.Create(s.Key, Copy(s.Value))));
            static int Priority(JsonObject entry) => Str(entry["evidence_strength"]) switch { "source_sink_cooccurrence" => 0, "operation" => 1, _ => 2 };
            var paths = entries.Where(e => Str(e["review_kind"]) == "path");
            var groups = entries.Where(e => Str(e["review_kind"]) == "observation")
                .OrderBy(e => IsReviewMaterial(Str(e["path"])!)).ThenBy(Priority).ThenBy(e => Str(e["path"])!, ChangedSnapshot.PathOrder).ThenBy(e => Str(e["symbol"])!, ChangedSnapshot.PathOrder);
            cache["entries"] = MapObjects(paths.Concat(groups).Select(e => (JsonObject)e.DeepClone()));
            audit["classified_boundary_count"] = (ulong)audit["classified_boundary_count"]! + (ulong)added;
            audit["counts"] = MapObjects(counts.OrderBy(p => FindingContract.FamilyOrder.Value[p.Key.Item1])
                .ThenBy(p => System.Array.IndexOf(AdmissionDispositions, p.Key.Item2))
                .Select(p => new JsonObject { ["capability"] = p.Key.Item1, ["disposition"] = p.Key.Item2, ["count"] = p.Value }));
        }
        cache["source_inputs"] = binding;
        cache = FindingContract.ReadInventory(JsonSerializer.SerializeToElement(cache, OutputContext.Default.JsonObject));
        fingerprint = InventoryFingerprint(cache);
        WriteAdmittedInventory(output, root, cache, fingerprint, replayOutput);
        return new() { ["mapping"] = mapping, ["input_fingerprint"] = fingerprint, ["review_count"] = entries.Count };
    }

    private static void WriteAdmittedInventory(string output, string root, JsonObject cache, string fingerprint, bool replayOutput)
    {
        if (replayOutput && Directory.Exists(output))
        {
            Reporting.ProjectReceipt.Outside(root, Path.GetFullPath(output));
            BoundProjectInventory(root, output, out var existing);
            Require(existing == fingerprint, "Existing inventory differs from this lead match");
        }
        else WriteNewInventory(output, root, cache, fingerprint);
    }

    private static JsonObject? MediumImpactHint(JsonObject e)
    {
        var cwes = Words(e, "cwe_candidates").ToArray();
        if (Str(e["capability"]) == "outbound_network_request" && Tagged(e, "url-shape:fixed-http-authority") && Tagged(e, "outbound-request:unresolved-client-options"))
            return new() { ["reason"] = "fixed_destination_client_options_research", ["target"] = Copy(e["location"]!["path"]),
                ["assumption"] = "The observed URL has fixed authority; inspect the separately supplied client options/hooks before closing destination selection. No attacker-selected destination or safe client configuration is established." };
        if (Tagged(e, "review-origin:decision-critical") && !cwes.SequenceEqual(["CWE-601"])) return null;
        if (cwes.Length == 0 || !cwes.All(c => c is "CWE-117" or "CWE-601" or "CWE-614" or "CWE-1004" or "CWE-942" or "CWE-352")) return null;
        return new() { ["reason"] = "medium_impact_relationship", ["target"] = Copy(e["location"]!["path"]),
            ["assumption"] = "Plausible medium-impact relationship retained in Comprehensive. Promote to Value when stronger evidence, a clearly justified fix or a consequential high-impact chain warrants it; this is not a safe verdict." };
    }

    private static string ObservationId(string path, string symbol, string anchor)
    {
        ulong hash = 0xcbf29ce484222325;
        foreach (var value in new[] { path, symbol, anchor })
        {
            foreach (byte b in Encoding.UTF8.GetBytes(value)) hash = unchecked((hash ^ b) * 0x100000001b3);
            hash = unchecked((hash ^ 0xff) * 0x100000001b3);
        }
        return "observation-review-" + hash.ToString("x16", CultureInfo.InvariantCulture);
    }

    private static JsonObject QuestionSubject(ReviewOperationIdentity index, JsonNode catalog, JsonObject e)
    {
        var location = e["location"]!.Deserialize(OutputContext.Default.Location)!;
        var (operation, stable, ambiguous) = index.For(location, Str(e["enclosing_symbol"]), Str(catalog["repository"]?["path_prefix"]) ?? "");
        var occurrence = new JsonObject { ["version"] = "mehscanFinding/v2" };
        occurrence["repository_key"] = Copy(catalog["repository"]?["repository_key"]);
        occurrence["weakness_identity"] = Copy(e["rule_id"]);
        occurrence["operation"] = operation;
        occurrence["operation_role"] = DebugLabel(Str(e["kind"])!);
        if (!stable || ambiguous) occurrence["snapshot_discriminator"] = $"{catalog["source_fingerprint"]}:{e["id"]}";
        var relationship = new JsonObject { ["kind"] = "operation_question" };
        string occurrenceKey = IdentityHash("mehscanFinding/v2", occurrence);
        var record = new JsonObject();
        if (index.LineFingerprint(location.Start.Line) is {} lineHash)
            record["primary_location_fingerprint"] = new JsonObject { ["location"] = Copy(e["location"]), ["primary_location_line_hash"] = lineHash };
        record["anchor_id"] = Copy(e["id"]);
        record["occurrence_key"] = occurrenceKey;
        record["subject_key"] = IdentityHash("mehscanSubject/v1", new JsonArray((JsonNode)occurrenceKey, relationship.DeepClone()));
        record["continuity"] = ambiguous ? "ambiguous" : !stable ? "snapshot_bound" : occurrence["repository_key"] == null ? "unscoped" : "structural";
        record["occurrence"] = occurrence;
        record["relationship_scope"] = relationship;
        return record;
    }
}
