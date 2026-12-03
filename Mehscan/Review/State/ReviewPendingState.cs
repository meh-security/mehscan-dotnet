using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject ReadPendingDraft(JsonElement draft)
    {
        ContractFields(draft, "schema_version", "origin", "kind", "question");
        var origin = Typed(draft, "origin", JsonValueKind.Object);
        string kind = Text(origin, "kind");
        var target = new JsonObject { ["kind"] = kind };
        if (kind == "decision")
        {
            ContractFields(origin, "kind", "decision_id");
            target["decision_id"] = Text(origin, "decision_id");
        }
        else
        {
            Require(kind == "change_pass", "Invalid question origin");
            ContractFields(origin, "kind", "plan_id", "path");
            target["plan_id"] = Text(origin, "plan_id");
            target["path"] = Text(origin, "path");
        }
        return new() { ["schema_version"] = Text(draft, "schema_version"), ["origin"] = target, ["kind"] = Text(draft, "kind"), ["question"] = Text(draft, "question") };
    }

    private sealed partial class LocalReviewState
    {
        private static bool CurrentQuestion(StreamState stream, JsonNode question)
        {
            var attempt = stream.Current;
            if (Num(question["generation"]) != attempt.Generation || !JsonNode.DeepEquals(question["assessment_context"], attempt.Binding["assessment_context"])) return false;
            var origin = question["origin"]!;
            if (Str(origin["decision_id"]) is not { } decision)
                return attempt.Plans.Count > 0 && JsonNode.DeepEquals(attempt.Plans[^1]!["plan_id"], origin["plan_id"]);
            var record = stream.Decisions[decision];
            return record != null && attempt.Admissions.Contains(decision) && stream.Heads.GetValueOrDefault(Subject(record["identity"]!, record["assessment_context"], attempt.Binding["deployment"]))?.Contains(decision) == true;
        }

        private static JsonObject AddPending(StreamState stream, JsonObject cmd)
        {
            var attempt = stream.Current;
            Require(JsonNode.DeepEquals(cmd["inventory_input_fingerprint"], attempt.Binding["inventory_input_fingerprint"]), "Pending question or fact belongs to a different inventory");
            if (Str(cmd["kind"]) == "fact")
            {
                string question = String(cmd, "question_id"), answer = String(cmd, "answer");
                PlanExplanation(answer);
                Require(stream.Pending.TryGetValue(question, out var pending) && CurrentQuestion(stream, pending), "Fact targets an unknown or superseded question");
                Require(cmd["evidence"] is JsonArray { Count: > 0 } evidence && evidence.All(e => Str(e?["source"]?["side"]) == "current"), "Fact updates require current source evidence");
                string fact = IdentityHash("mehscanPendingFact/v1", new JsonArray(Copy(cmd["key"]), Copy(cmd["generation"]), Copy(cmd["inventory_input_fingerprint"]),
                    (JsonNode)question, (JsonNode)answer, Copy(cmd["evidence"])));
                stream.Facts.TryAdd(fact, new() { ["fact_id"] = fact, ["question_id"] = question, ["generation"] = attempt.Generation,
                    ["inventory_input_fingerprint"] = Copy(cmd["inventory_input_fingerprint"]), ["answer"] = answer, ["evidence"] = Copy(cmd["evidence"]) });
                return new() { ["status"] = "evidence_available", ["generation"] = attempt.Generation, ["question_id"] = question, ["fact_id"] = fact, ["revalidation_required"] = true };
            }
            var drafts = cmd["drafts"] as JsonArray;
            Require(Str(cmd["kind"]) == "pending" || drafts is { Count: >= 1 and <= 256 }, "Expected one to 256 pending questions");
            var ids = new JsonArray();
            foreach (var draft in drafts != null ? Objects(drafts) : [Object(cmd, "draft")])
            {
                string kind = String(draft, "kind"), text = String(draft, "question");
                Require(Str(draft["schema_version"]) == "1" && kind is "source_authority" or "control_coverage" or "caller_reachability" or "configuration" or "other", "Invalid pending question");
                PlanExplanation(text);
                var origin = Object(draft, "origin");
                string? subject = null;
                if (Str(origin["kind"]) == "decision")
                {
                    var record = stream.Decisions[String(origin, "decision_id")] ?? throw new InvalidDataException("Unknown pending decision");
                    var response = record["response"]!;
                    Require(Str(response["decision"]) == "needs_review" && (Words(response, "checks").Contains(text) ||
                        response["investigation"] is {} trace && Words(trace, "blockers").Contains(text)), "Pending question must match an explicit check or blocker");
                    subject = Str(record["identity"]!["subject_key"]);
                }
                else
                {
                    var saved = attempt.Plans.LastOrDefault();
                    Require(Str(origin["kind"]) == "change_pass" && saved != null && JsonNode.DeepEquals(saved["plan_id"], origin["plan_id"]) &&
                        Objects(saved["plan"]!["change_pass"]).Any(c => JsonNode.DeepEquals(c["path"], origin["path"]) && Str(c["status"]) == "needs_review" &&
                        Words(c, "questions").Contains(text)), "Pending question must belong to the current change-pass plan");
                }
                string id = IdentityHash("mehscanPendingQuestion/v1", new JsonArray(Copy(cmd["key"]), Copy(cmd["generation"]), Copy(origin), (JsonNode)kind, (JsonNode)text));
                var entry = new JsonObject { ["question_id"] = id, ["generation"] = attempt.Generation, ["assessment_context"] = Copy(attempt.Binding["assessment_context"]),
                    ["subject_key"] = subject, ["origin"] = Copy(origin), ["kind"] = kind, ["question"] = text };
                Require(CurrentQuestion(stream, entry), "Pending origin has been superseded or is outside the current generation");
                stream.Pending.TryAdd(id, entry);
                ids.Add((JsonNode)id);
            }
            var result = new JsonObject { ["status"] = "pending", ["generation"] = attempt.Generation };
            if (drafts == null) result["question_id"] = Copy(ids[0]);
            else result["question_ids"] = ids;
            return result;
        }

        private static IEnumerable<(JsonObject Question, string? Review, JsonObject[] Facts, bool Fresh)> PendingEvidence(StreamState stream)
        {
            var facts = stream.Facts.Values.Where(f => Num(f["generation"]) == stream.Current.Generation).ToLookup(f => Str(f["question_id"])!);
            foreach (var (id, question) in stream.Pending.Where(p => CurrentQuestion(stream, p.Value)))
            {
                var updates = facts[id].ToArray();
                string? review = Str(question["origin"]!["decision_id"]) is {} origin ? Str(stream.Decisions[origin]!["response"]!["review_id"]) : null;
                yield return (question, review, updates, updates.Any(f => !stream.FactReviews.ContainsKey(String(f, "fact_id"))));
            }
        }

        private static (JsonArray Questions, JsonArray Facts) PendingWork(StreamState stream, SortedSet<string> ids, bool resume)
        {
            var entries = PendingEvidence(stream).Where(p => p.Review == null || ids.Contains(p.Review)).ToArray();
            if (resume) ids.IntersectWith(entries.Where(p => p.Fresh && p.Review != null).Select(p => p.Review!));
            var kept = entries.Where(p => p.Review == null || ids.Contains(p.Review)).ToArray();
            return (new(kept.Select(p => Copy(p.Question)).ToArray()), new(kept.SelectMany(p => p.Facts.Select(f => Copy(f))).ToArray()));
        }

        private static JsonArray PendingView(StreamState stream) => MapObjects(PendingEvidence(stream).Select(p =>
        {
            var result = Pick(p.Question, "question_id", "kind", "question", "origin");
            result["state"] = p.Facts.Length == 0 ? "awaiting_evidence" : p.Fresh ? "evidence_available" : "pending_after_revalidation";
            result["fact_ids"] = JsonStrings(p.Facts.Select(f => String(f, "fact_id")));
            result["resume_review_ids"] = p.Review == null ? new JsonArray() : JsonStrings([p.Review]);
            result["revalidation_required"] = p.Fresh;
            result["needs_adjudication"] = p.Facts.Select(f => Str(f["answer"])).Distinct().Skip(1).Any();
            return result;
        }));
    }
}
