using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class LocalReviewState
    {
        private static JsonObject Plan(JsonObject cmd, StreamState stream)
        {
            Require(Reserved(stream).Count == 0, "Release active assignments before replacing the plan");
            if (cmd["work_package"] != null) ValidatePackage(stream, cmd);
            var attempt = stream.Current;
            var plan = Object(cmd, "plan");
            ValidatePlan(attempt.Binding, plan);
            string? parent = attempt.Plans.Count == 0 ? null : Str(attempt.Plans[^1]!["plan_id"]);
            Require(parent == Str(cmd["expected_plan_id"]), "Completion plan changed. Supply the current parent plan ID.");
            string id = IdentityHash("mehscanCompletionPlan/v1", new JsonArray(Copy(cmd["key"]), Copy(cmd["generation"]), (JsonNode?)parent, Copy(plan)));
            var saved = new JsonObject { ["plan_id"] = id, ["parent_plan_id"] = parent, ["generation"] = attempt.Generation, ["plan"] = Copy(plan) };
            if (cmd["work_package"] is {} package)
            {
                saved["work_package_id"] = Copy(package["package_id"]);
                if (package["payload"]!["knowledge"]?["sharing"] is {} sharing) stream.Sharing = Copy(sharing);
            }
            attempt.Plans.Add((JsonNode)saved);
            return new() { ["status"] = "planned", ["generation"] = attempt.Generation, ["plan_id"] = id };
        }

        private static JsonObject CompletionView(JsonNode saved, JsonObject binding, SortedDictionary<string,JsonObject> subjects)
        {
            var plan = saved["plan"]!;
            List<string> missing = [], pending = [], issues = [], unassessed = [], limited = [];
            var changes = new JsonArray();
            var pendingChanges = new JsonArray();
            foreach (string id in Words(plan, "selected_review_ids"))
            {
                var state = subjects[Subject(binding["subjects"]![id]!, binding["assessment_context"], binding["deployment"])];
                if (Str(state["state"]) != "recorded") missing.Add(id);
                else if (Str(state["decision"]) == "needs_review") pending.Add(id);
                else if (Str(state["decision"]) == "issue") issues.Add(id);
            }
            foreach (var change in Objects(plan["change_pass"]))
            {
                string path = Str(change["path"])!;
                switch (Str(change["status"]))
                {
                    case "unassessed": unassessed.Add(path); break;
                    case "coverage_gap": case "deferred": limited.Add(path); break;
                    case "needs_review": pendingChanges.Add((JsonNode)Pick(change, "path", "questions", "native_review_ids")); break;
                }
                var entry = Pick(change, "path", "status", "summary", "questions", "native_review_ids");
                entry["evidence"] = MapObjects(Objects(change["evidence"]).Select(e => Pick(e, "artifact_id", "source", "revision")));
                changes.Add((JsonNode)entry);
            }
            bool complete = missing.Count + unassessed.Count + limited.Count == 0;
            bool limits = limited.Count > 0 || plan["native_coverage_limits"]!.AsArray().Count > 0 || plan["deferred_review_ids"]!.AsObject().Count > 0;
            return new() { ["plan_id"] = Copy(saved["plan_id"]), ["policy"] = Copy(plan["policy"]), ["status"] = !complete ? "incomplete" : limits ? "complete_with_limits" : "complete",
                ["accounting_complete"] = unassessed.Count == 0, ["review_work_complete"] = complete, ["selected_review_count"] = plan["selected_review_ids"]!.AsArray().Count,
                ["deferred_review_ids"] = Copy(plan["deferred_review_ids"]), ["excluded_review_ids"] = Copy(plan["excluded_review_ids"]) ?? new JsonObject(),
                ["missing_or_conflicting_review_ids"] = JsonStrings(missing), ["pending_review_ids"] = JsonStrings(pending), ["issue_review_ids"] = JsonStrings(issues),
                ["unassessed_changed_paths"] = JsonStrings(unassessed), ["limited_changed_paths"] = JsonStrings(limited), ["pending_changed_effects"] = pendingChanges,
                ["changed_paths"] = changes, ["native_coverage_limits"] = Copy(plan["native_coverage_limits"]), ["security_resolution"] = "not_established" };
        }
    }
}
