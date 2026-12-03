using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject ReadWorkPackage(string path)
    {
        var file = Read(path);
        ContractFields(file, "package_id", "payload");
        var input = Typed(file, "payload", JsonValueKind.Object);
        ContractFields(input, "schema_version", "generation", "snapshot_id", "plan_id", "inventory_input_fingerprint", "repository", "assessment_context", "impact_scope",
            "review_ids", "policy", "runtime", "planned_review_ids", "deferred_review_ids", "excluded_review_ids", "expected_parents", "parent_decisions", "pending_questions",
            "evidence_updates", "change_pass", "knowledge", "deployment");
        var payload = JsonObject.Create(input)!;
        foreach (string field in new[] { "schema_version", "snapshot_id", "plan_id", "inventory_input_fingerprint", "policy" }) Text(input, field);
        Number(input, "generation");
        foreach (string field in new[] { "repository", "assessment_context", "expected_parents" }) Typed(input, field, JsonValueKind.Object);
        foreach (string field in new[] { "review_ids", "planned_review_ids" }) Strings(input, field);
        foreach (string field in new[] { "parent_decisions", "pending_questions", "evidence_updates", "change_pass" })
            Require(Array(input, field).All(e => e.ValueKind == JsonValueKind.Object), $"Invalid work package {field}");
        foreach (var fact in Array(input, "evidence_updates")) Text(fact, "fact_id");
        payload["deferred_review_ids"] = PlanMap(input, "deferred_review_ids");
        if (PlanMap(input, "excluded_review_ids", optional: true).Count == 0) payload.Remove("excluded_review_ids");
        if (!payload.ContainsKey("impact_scope")) payload["impact_scope"] = null;
        Require(payload["impact_scope"] == null || payload["impact_scope"] is JsonObject, "Invalid work impact scope");
        if (payload["runtime"] == null) payload.Remove("runtime");
        else payload["runtime"] = PlanRuntime(Typed(input, "runtime", JsonValueKind.Object), Text(input, "policy"));
        if (input.TryGetProperty("knowledge", out var knowledge))
        {
            ContractFields(knowledge, "items", "by_review", "omitted_source_links", "sharing", "lead_matches", "threat_model_checks", "omitted_model_checks", "restored_review_history");
            var items = Typed(knowledge, "items", JsonValueKind.Array);
            var reviews = Typed(knowledge, "by_review", JsonValueKind.Object);
            bool leads = knowledge.TryGetProperty("lead_matches", out _) && Typed(knowledge, "lead_matches", JsonValueKind.Array).GetArrayLength() > 0;
            bool models = (knowledge.TryGetProperty("threat_model_checks", out _) && Typed(knowledge, "threat_model_checks", JsonValueKind.Array).GetArrayLength() > 0) ||
                (knowledge.TryGetProperty("omitted_model_checks", out _) && Number(knowledge, "omitted_model_checks") > 0);
            if (items.GetArrayLength() == 0 && !reviews.EnumerateObject().Any() && payload["knowledge"]!["sharing"] == null && !leads && !models &&
                !knowledge.TryGetProperty("restored_review_history", out _)) payload.Remove("knowledge");
        }
        return new() { ["package_id"] = Text(file, "package_id"), ["payload"] = payload };
    }

    private sealed partial class LocalReviewState
    {
        private static void CheckSharing(StreamState stream, JsonNode? sharing) =>
            Require(JsonNode.DeepEquals(stream.Sharing, sharing) || stream.Sharing == null && stream.Decisions.Count == 0,
                "Review journal belongs to a different sharing audience");

        internal void CheckCloseKnowledge(string key, WorkKnowledge? selection)
        {
            if (!streams.TryGetValue(key, out var stream)) throw new InvalidDataException("Unknown state stream");
            var attempt = stream.Current;
            if (selection == null)
            {
                Require(stream.Sharing == null && attempt.Premises.Values.All(ids => ids.Length == 0), "Finishing a knowledge-bound review requires its memory store and inventory");
                return;
            }
            CheckSharing(stream, selection.Sharing);
            selection = ForCurrentModel(key, selection);
            foreach (var record in Objects(CurrentRecords(key, false)))
                Require(selection.Premises(record["identity"]!).SequenceEqual(attempt.Premises.GetValueOrDefault(String(record, "decision_id")) ?? []),
                    "Applicable knowledge changed after admission. Refresh affected work before finishing.");
        }

        internal JsonObject Work(string key, ulong generation, string owner, JsonObject binding, string[]? requested, bool resume, string? assignment,
            bool readCompleted, WorkKnowledge selection)
        {
            if (!streams.TryGetValue(key, out var stream)) throw new InvalidDataException("Unknown state stream");
            var attempt = stream.Current;
            Require(attempt.Status == "running" && attempt.Generation == generation && attempt.Owner == owner &&
                JsonNode.DeepEquals(attempt.Binding["inventory_input_fingerprint"], binding["inventory_input_fingerprint"]) &&
                JsonNode.DeepEquals(attempt.Binding["deployment"], binding["deployment"]), "Work requires the current inventory, deployment and owned generation");
            requested = AvailableReviews(stream, requested, assignment, readCompleted);
            var payload = WorkPayload(stream, requested, resume);
            var context = ForCurrentModel(key, selection).Context(payload, binding);
            CheckSharing(stream, selection.Sharing);
            if (context != null) payload["knowledge"] = context;
            return Package(payload);
        }

        private static JsonObject Package(JsonObject payload) => new() { ["package_id"] = IdentityHash("mehscanReviewWork/v1", payload), ["payload"] = payload };

        private static JsonObject WorkPayload(StreamState stream, string[]? requested, bool resume)
        {
            var attempt = stream.Current;
            var binding = attempt.Binding;
            if (attempt.Plans.Count == 0) throw new InvalidDataException("Work requires a current completion plan");
            var saved = attempt.Plans[^1]!;
            var plan = saved["plan"]!;
            var selected = Words(plan, "selected_review_ids").ToHashSet(StringComparer.Ordinal);
            var ids = new SortedSet<string>(requested ?? selected.ToArray(), ChangedSnapshot.PathOrder);
            Require((requested == null || requested.Length == ids.Count) && ids.IsSubsetOf(selected), "Work IDs must be distinct and selected in the current plan");
            var (questions, updates) = PendingWork(stream, ids, resume);
            var heads = new JsonObject();
            var parents = new SortedSet<string>(StringComparer.Ordinal);
            foreach (string id in ids)
            {
                var subject = Subject(binding["subjects"]![id]!, binding["assessment_context"], binding["deployment"]);
                var current = stream.Heads.GetValueOrDefault(subject);
                heads[id] = current == null ? new JsonArray() : JsonStrings(current);
                if (current != null) parents.UnionWith(current);
            }
            var payload = new JsonObject { ["schema_version"] = "1", ["generation"] = attempt.Generation, ["snapshot_id"] = attempt.Snapshot,
                ["plan_id"] = Copy(saved["plan_id"]), ["inventory_input_fingerprint"] = Copy(binding["inventory_input_fingerprint"]),
                ["repository"] = Copy(binding["repository"]), ["assessment_context"] = Copy(binding["assessment_context"]), ["impact_scope"] = Copy(binding["impact_scope"]),
                ["review_ids"] = JsonStrings(ids), ["policy"] = Copy(plan["policy"]) };
            if (binding["deployment"] != null) payload["deployment"] = Copy(binding["deployment"]);
            if (plan["runtime"] != null) payload["runtime"] = Copy(plan["runtime"]);
            payload["planned_review_ids"] = Copy(plan["selected_review_ids"]);
            payload["deferred_review_ids"] = Copy(plan["deferred_review_ids"]);
            if (plan["excluded_review_ids"] != null) payload["excluded_review_ids"] = Copy(plan["excluded_review_ids"]);
            payload["expected_parents"] = heads;
            payload["parent_decisions"] = new JsonArray(parents.Select(id => Copy(stream.Decisions[id])).ToArray());
            payload["pending_questions"] = questions;
            payload["evidence_updates"] = updates;
            payload["change_pass"] = Copy(plan["change_pass"]);
            return payload;
        }

        private static void ValidatePackage(StreamState stream, JsonObject cmd)
        {
            var package = Object(cmd, "work_package");
            var payload = Object(package, "payload");
            var ids = Words(payload, "review_ids").ToArray();
            var expected = WorkPayload(stream, ids, false);
            if (payload["knowledge"] is {} context) expected["knowledge"] = Copy(context);
            CheckSharing(stream, payload["knowledge"]?["sharing"]);
            var canonical = Package(expected);
            Require(JsonNode.DeepEquals(package, canonical), "Work package integrity, generation, plan, parents or evidence changed. Request fresh work.");
            Require(Objects(cmd["records"]).All(r => ids.Contains(Str(r["response"]!["review_id"]), StringComparer.Ordinal)), "Response includes work outside the selected handoff");
            cmd["work_package"] = canonical;
        }

        private static string[] PackagePremises(JsonNode? context, string review)
        {
            var revisions = (context?["by_review"]?[review] as JsonArray)?.Select(n => Str(n)!).ToHashSet(StringComparer.Ordinal);
            return revisions == null ? [] : Objects(context!["items"]).Where(i => Str(i["author"]) != "mehscan:review" && revisions.Contains(Str(i["revision_id"])!))
                .Select(i => Str(i["revision_id"])!).ToArray();
        }
    }
}
