using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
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
                JsonNode.DeepEquals(attempt.Binding["inventory_input_fingerprint"], binding["inventory_input_fingerprint"]), "Work requires the current inventory and owned generation");
            requested = AvailableReviews(stream, requested, assignment, readCompleted);
            var payload = WorkPayload(stream, requested, resume);
            var context = selection.Context(payload, binding);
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
                var subject = Subject(binding["subjects"]![id]!, binding["assessment_context"]);
                var current = stream.Heads.GetValueOrDefault(subject);
                heads[id] = current == null ? new JsonArray() : JsonStrings(current);
                if (current != null) parents.UnionWith(current);
            }
            var payload = new JsonObject { ["schema_version"] = "1", ["generation"] = attempt.Generation, ["snapshot_id"] = attempt.Snapshot,
                ["plan_id"] = Copy(saved["plan_id"]), ["inventory_input_fingerprint"] = Copy(binding["inventory_input_fingerprint"]),
                ["repository"] = Copy(binding["repository"]), ["assessment_context"] = Copy(binding["assessment_context"]), ["impact_scope"] = Copy(binding["impact_scope"]),
                ["review_ids"] = JsonStrings(ids), ["policy"] = Copy(plan["policy"]) };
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
