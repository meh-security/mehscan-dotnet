using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class LocalReviewState
    {
        private static bool Reusable(JsonNode payload) => payload["runtime"] is {} runtime && runtime["orchestration"] == null &&
            payload["impact_scope"] == null && payload["change_pass"] is JsonArray { Count: 0 } &&
            Objects(payload["pending_questions"]).All(p => Str(p["origin"]?["kind"]) == "decision");

        private static HashSet<string> PendingReviews(StreamState stream, JsonNode payload) => Objects(payload["pending_questions"])
            .Select(p => String(stream.Decisions[String(p["origin"]!, "decision_id")]!["response"]!, "review_id")).ToHashSet(StringComparer.Ordinal);

        private static bool MatchesPremises(Attempt attempt, JsonNode payload, string review, string decision) =>
            (attempt.Premises.GetValueOrDefault(decision) ?? []).SequenceEqual(PackagePremises(payload["knowledge"], review));

        private static bool MatchingHead(StreamState stream, JsonNode payload, string review, bool requirePlan)
        {
            if (payload["expected_parents"]![review] is not JsonArray { Count: 1 } parents) return false;
            string id = Str(parents[0])!;
            return stream.Current.Admissions.Contains(id) && Settled(stream.Decisions[id]!) && MatchesPremises(stream.Current, payload, review, id) &&
                (!requirePlan || stream.Current.Reusable.GetValueOrDefault(id) == Str(payload["plan_id"]));
        }

        internal JsonObject RemainingWork(string key, JsonObject package, WorkKnowledge selection)
        {
            var payload = Object(package, "payload");
            if (!Reusable(payload)) return package;
            var stream = streams[key];
            var blocked = PendingReviews(stream, payload);
            var remaining = Words(payload, "review_ids").Where(id => blocked.Contains(id) || !MatchingHead(stream, payload, id, true)).ToArray();
            if (remaining.Length == payload["review_ids"]!.AsArray().Count) return package;
            var work = WorkPayload(stream, remaining, false);
            if (ForCurrentModel(key, selection).Context(work, stream.Current.Binding) is {} context) work["knowledge"] = context;
            return Package(work);
        }

        private static JsonObject Reuse(StreamState stream, JsonObject cmd)
        {
            ValidatePackage(stream, cmd);
            var payload = cmd["work_package"]!["payload"]!;
            Require(Reusable(payload), "memory reuse requires a bound full-source work package without a change pass");
            var current = stream.Current;
            var previous = stream.Attempts.FirstOrDefault(a => a.Generation == Number(cmd, "previous_generation") && a.Id == Str(cmd["previous_attempt"])) ??
                throw new InvalidDataException("retained memory generation does not exist in this native stream");
            Require(previous.Generation < current.Generation && previous.Status == "finished" && JsonNode.DeepEquals(previous.Binding, current.Binding),
                "memory reuse requires matching native bindings from an earlier finished generation");
            var priorPlan = previous.Plans.LastOrDefault() ?? throw new InvalidDataException("earlier generation lacks a native completion plan");
            Require(JsonNode.DeepEquals(priorPlan["plan"], current.Plans[^1]!["plan"]), "memory reuse requires the same native plan and review runtime");
            var blocked = PendingReviews(stream, payload);
            var reserved = Reserved(stream);
            var reviews = new SortedSet<string>(ChangedSnapshot.PathOrder);
            var records = new JsonArray();
            foreach (string id in Words(cmd, "decision_ids"))
            {
                var record = stream.Decisions[id] ?? throw new InvalidDataException("retained decision is missing from native state");
                string review = String(record["response"]!, "review_id");
                if (previous.Admissions.Contains(id) && previous.Reusable.GetValueOrDefault(id) == Str(priorPlan["plan_id"]) && Settled(record) &&
                    MatchesPremises(previous, payload, review, id) && !blocked.Contains(review) && !reserved.Contains(review) &&
                    payload["expected_parents"]![review] is JsonArray { Count: 1 } parents && Str(parents[0]) == id && !current.Admissions.Contains(id) && reviews.Add(review))
                    records.Add(Copy(record));
            }
            var remaining = JsonStrings(Words(payload, "review_ids").Where(id => !reviews.Contains(id) && (blocked.Contains(id) || !MatchingHead(stream, payload, id, false))));
            var decisions = JsonStrings(Objects(records).Select(r => String(r, "decision_id")));
            if (records.Count > 0)
            {
                var provenance = new JsonObject { ["kind"] = "exact_memory_reuse", ["batch"] = Copy(cmd["batch"]), ["previous_generation"] = previous.Generation,
                    ["work_package_id"] = Copy(cmd["work_package"]!["package_id"]), ["decision_ids"] = Copy(decisions) };
                Record(new() { ["records"] = records, ["supersessions"] = new JsonArray(), ["provenance"] = provenance, ["work_package"] = Copy(cmd["work_package"]) }, stream);
                foreach (var record in Objects(records)) current.Reusable[String(record, "decision_id")] = String(payload, "plan_id");
            }
            return new() { ["status"] = "memory_reuse", ["generation"] = current.Generation, ["decision_ids"] = decisions, ["reused_review_ids"] = JsonStrings(reviews),
                ["remaining_review_ids"] = remaining, ["model_calls"] = 0 };
        }
    }
}
