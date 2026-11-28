using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class LocalReviewState
    {
        private static bool Active(StreamState stream, JsonObject assignment) => Num(assignment["generation"]) == stream.Current.Generation && Str(assignment["status"]) == "active";

        private static HashSet<string> Reserved(StreamState stream) => stream.Assignments.Values.Where(a => Active(stream, a)).SelectMany(a => Words(a, "review_ids")).ToHashSet(StringComparer.Ordinal);

        private static string[]? AvailableReviews(StreamState stream, string[]? requested, string? assignment, bool readCompleted)
        {
            if (assignment != null)
            {
                if (!stream.Assignments.TryGetValue(assignment, out var item) || !(Active(stream, item) || readCompleted && Num(item["generation"]) == stream.Current.Generation && Str(item["status"]) == "completed"))
                    throw new InvalidDataException("Assignment unavailable in this generation");
                var ids = Words(item, "review_ids").ToArray();
                Require(requested == null || requested.Order(ChangedSnapshot.PathOrder).SequenceEqual(ids), "Requested reviews differ from assignment");
                return ids;
            }
            Require(!readCompleted, "Reading a completed assignment requires its ID");
            var reserved = Reserved(stream);
            if (reserved.Count == 0) return requested;
            if (requested == null) return Words(stream.Current.Plans[^1]!["plan"]!, "selected_review_ids").Where(id => !reserved.Contains(id)).ToArray();
            Require(!reserved.Overlaps(requested), "Requested review belongs to an active assignment");
            return requested;
        }

        private static bool Settled(JsonNode record) => record["response"] is {} response && Str(response["decision"]) != "needs_review" && !Words(response, "checks").Any()
            && (response["investigation"] is not {} trace || !Words(trace, "blockers").Any());

        private static JsonObject AssignmentCommand(StreamState stream, JsonObject cmd)
        {
            string id = String(cmd, "assignment");
            if (Str(cmd["kind"]) == "release")
            {
                if (!stream.Assignments.TryGetValue(id, out var item) || !Active(stream, item)) throw new InvalidDataException("Assignment is unavailable");
                item["status"] = "released";
                return new() { ["status"] = "released", ["assignment_id"] = id, ["generation"] = stream.Current.Generation };
            }
            ValidatePackage(stream, cmd);
            var package = Object(cmd, "work_package");
            var payload = Object(package, "payload");
            var ids = Words(payload, "review_ids").ToArray();
            Require(ids.Length > 0 && !stream.Assignments.ContainsKey(id) && !Reserved(stream).Overlaps(ids), "Assignment requires available reviews and a fresh ID");
            foreach (string review in ids)
            {
                if (payload["expected_parents"]![review] is not JsonArray { Count: 1 } parents) continue;
                string parent = Str(parents[0])!;
                Require(!stream.Current.Admissions.Contains(parent) || !Settled(stream.Decisions[parent]!) ||
                    !(stream.Current.Premises.GetValueOrDefault(parent) ?? []).SequenceEqual(PackagePremises(payload["knowledge"], review)), "Assignment includes a settled current review");
            }
            var assignment = new JsonObject { ["generation"] = stream.Current.Generation, ["package"] = Copy(package["package_id"]), ["worker"] = Copy(cmd["worker"]),
                ["review_ids"] = JsonStrings(ids), ["status"] = "active" };
            if (payload["runtime"]?["orchestration"] is {} policy)
            {
                ulong total = Number(policy["run_limits"]!, "model_calls"), perCase = Number(policy["case_limits"]!, "model_calls");
                ulong used = 0;
                foreach (var item in stream.Assignments.Values.Where(a => Num(a["generation"]) == stream.Current.Generation))
                    used += Num(item["reserved_model_calls"]) ?? 0;
                ulong capacity = perCase > ulong.MaxValue / (ulong)ids.Length ? ulong.MaxValue : perCase * (ulong)ids.Length;
                ulong want = Num(cmd["reserve_calls"]) ?? Math.Min(capacity, total);
                Require(used <= total && want > 0 && want <= total - used && want <= capacity, "Worker call reservation exceeds the available allowance");
                assignment["reserved_model_calls"] = want;
            }
            else Require(cmd["reserve_calls"] == null, "Reserving calls requires a tiered plan");
            stream.Assignments.Add(id, assignment);
            if (payload["knowledge"]?["sharing"] is {} sharing) stream.Sharing = Copy(sharing);
            return new() { ["status"] = "allocated", ["assignment_id"] = id, ["assignment"] = Copy(assignment) };
        }

        private static JsonObject? CompleteAssignment(StreamState stream, JsonObject cmd)
        {
            var submitted = Objects(cmd["records"]).Select(r => String(r["response"]!, "review_id")).Order(ChangedSnapshot.PathOrder).ToArray();
            if (Str(cmd["assignment"]) is not {} id)
            {
                Require(!Reserved(stream).Overlaps(submitted), "Reserved reviews require their assignment ID");
                return null;
            }
            if (!stream.Assignments.TryGetValue(id, out var assignment) || !Active(stream, assignment)) throw new InvalidDataException("Assignment is unavailable");
            Require(JsonNode.DeepEquals(cmd["work_package"]?["package_id"], assignment["package"]) && submitted.SequenceEqual(Words(assignment, "review_ids")),
                "Assigned response must complete exactly its assigned work package");
            assignment["status"] = "completed";
            return new() { ["assignment_id"] = id, ["worker"] = Copy(assignment["worker"]) };
        }

        private static JsonArray AssignmentView(StreamState stream, bool history) => MapObjects(stream.Assignments.Where(p => history || Num(p.Value["generation"]) == stream.Current.Generation).Select(p =>
        {
            var item = p.Value.DeepClone().AsObject();
            item["assignment_id"] = p.Key;
            if (Str(item["status"]) == "active" && (!Active(stream, item) || stream.Current.Status != "running")) item["status"] = "expired";
            return item;
        }));
    }
}
