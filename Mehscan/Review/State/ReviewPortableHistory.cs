using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class LocalReviewState
    {
        internal JsonObject PortableHistory(string key)
        {
            if (!streams.TryGetValue(key, out var stream)) return new();
            var view = View(key, true);
            var result = Pick(view, "decisions", "supersessions", "admission_provenance", "completion_plans", "pending_history", "fact_history",
                "fact_review_admissions", "pending_questions");
            result["attempts"] = MapObjects(Objects(view["attempts"]).Select(a =>
            {
                var row = Pick(a, "generation", "attempt_id", "snapshot_id", "status", "admissions", "model_checkpoints");
                row["binding"] = Pick(a["binding"]!, "repository", "source_fingerprint", "inventory_input_fingerprint", "assessment_context", "deployment");
                return row;
            }));
            result["open_review_ids"] = JsonStrings(Words(view["completion"]!, "missing_or_conflicting_review_ids")
                .Concat(Words(view["completion"]!, "pending_review_ids")).Distinct(StringComparer.Ordinal));
            return result;
        }
    }

    private static JsonArray CaseFileDependencies(SqliteCommand? cmd, string repository, string stream)
    {
        var results = new JsonArray();
        if (cmd == null || !HasMemoryTable(cmd, "assessment_file_dependencies")) return results;
        Bind(cmd, """
            SELECT DISTINCT a.decision_id,d.role,d.path,i.sha256,b.inventory_fingerprint FROM batch_assessments x
            JOIN assessment_batches b ON b.id=x.batch_id JOIN snapshots s ON s.id=b.snapshot_id
            JOIN assessments a ON a.id=x.assessment_id JOIN assessment_file_dependencies d ON d.assessment_id=a.id
            LEFT JOIN snapshot_inputs i ON i.snapshot_id=b.snapshot_id AND i.path=d.path
            WHERE s.repository_id=$p0 AND b.stream=$p1 ORDER BY a.decision_id,d.role,d.path,i.sha256,b.inventory_fingerprint
            """, repository, stream);
        using var rows = cmd.ExecuteReader();
        while (rows.Read()) results.Add((JsonNode)new JsonObject { ["decision_id"] = rows.GetString(0), ["role"] = rows.GetString(1),
            ["path"] = rows.GetString(2), ["sha256"] = rows.IsDBNull(3) ? null : rows.GetString(3), ["inventory_fingerprint"] = rows.GetString(4) });
        return results;
    }

    private static void ValidatePortableHistory(IEnumerable<JsonElement> history, JsonNode repository)
    {
        foreach (var segment in history)
        {
            ContractFields(segment, "decisions", "supersessions", "admission_provenance", "completion_plans", "pending_history", "fact_history",
                "fact_review_admissions", "pending_questions", "attempts", "open_review_ids", "file_dependencies");
            var saved = Typed(segment, "decisions", JsonValueKind.Object);
            var decisions = new HashSet<string>(StringComparer.Ordinal);
            foreach (var d in saved.EnumerateObject())
            {
                var record = FindingContract.ReadReview(d.Value, "ReviewDecisionRecord");
                Require(Str(record["decision_id"]) == d.Name && JsonNode.DeepEquals(record["repository"], repository) && decisions.Add(d.Name), "Archived native decision differs from its repository or ID");
            }
            foreach (var attempt in Array(segment, "attempts"))
            {
                var binding = Typed(attempt, "binding", JsonValueKind.Object);
                Require(JsonNode.DeepEquals(JsonNode.Parse(Field(binding, "repository").GetRawText()), repository) && Strings(attempt, "admissions").All(decisions.Contains),
                    "Archived attempt refers to missing native decisions or a different repository");
            }
            foreach (var link in Typed(segment, "supersessions", JsonValueKind.Object).EnumerateObject())
                Require(decisions.Contains(Text(link.Value, "decision_id")) && Strings(link.Value, "parents").All(decisions.Contains), "Native supersession refers to missing decisions");
            foreach (var dep in Array(segment, "file_dependencies"))
                Require(decisions.Contains(Text(dep, "decision_id")) && RelativeArtifactPath(Text(dep, "path")) &&
                    (ModelNullableText(dep, "sha256") is not {} digest || ValidPublishedHash(digest)), "Invalid archived native file dependency");
            var questions = Typed(segment, "pending_history", JsonValueKind.Object).EnumerateObject().ToDictionary(p => p.Name, p => p.Value, StringComparer.Ordinal);
            foreach (var (id, question) in questions)
            {
                var origin = Typed(question, "origin", JsonValueKind.Object);
                Require(Text(question, "question_id") == id && (OptionalText(origin, "decision_id") is not {} prior || decisions.Contains(prior)),
                    "Archived question refers to a missing decision");
            }
            foreach (var fact in Typed(segment, "fact_history", JsonValueKind.Object).EnumerateObject())
                Require(fact.Name == Text(fact.Value, "fact_id") && questions.ContainsKey(Text(fact.Value, "question_id")), "Archived fact refers to a missing question");
            foreach (var question in Array(segment, "pending_questions"))
                Require(questions.ContainsKey(Text(question, "question_id")), "Pending native work refers to a missing archived question");
            Strings(segment, "open_review_ids");
        }
    }

    private static JsonObject? RestoredReviewContext(SqliteCommand cmd, LocalSnapshot snapshot, string stream, string? deployment)
    {
        var restored = ReadCaseHistory(cmd, snapshot.RepositoryId, stream, deployment);
        if (restored == null) return null;
        var pending = new JsonArray();
        var decisions = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        var reviewIds = new SortedSet<string>(ChangedSnapshot.PathOrder);
        foreach (var history in Objects(restored["review_history"]))
        {
            var attempts = Objects(history["attempts"]).Where(a => Str(a["binding"]?["deployment"]) == deployment).ToArray();
            foreach (string id in attempts.SelectMany(a => Words(a, "admissions")).Distinct(StringComparer.Ordinal))
            {
                var decision = history["decisions"]![id]!;
                var deps = Objects(history["file_dependencies"]).Where(d => Str(d["decision_id"]) == id).ToArray();
                bool applies = Str(decision["source_fingerprint"]) == snapshot.Source || deps.Length > 0 && deps.All(d =>
                    Str(d["sha256"]) is {} digest && Str(snapshot.Files[Str(d["path"])!]) == digest);
                var row = Pick(decision, "decision_id", "identity", "source_fingerprint");
                row["review_id"] = Copy(decision["response"]?["review_id"]);
                row["summary"] = Copy(decision["response"]?["summary"]);
                row["status"] = applies ? "historical" : "needs_reassessment";
                row["file_dependencies"] = MapObjects(deps.Select(d => d.DeepClone().AsObject()));
                decisions[id] = row;
            }
            if (attempts.Length == 0 || !JsonNode.DeepEquals(attempts[^1], history["attempts"]!.AsArray()[^1])) continue;
            reviewIds.UnionWith(Words(history, "open_review_ids"));
            foreach (var question in Objects(history["pending_questions"])) pending.Add(Copy(question));
        }
        return new() { ["archive_id"] = Copy(restored["archive_id"]), ["open_review_ids"] = JsonStrings(reviewIds), ["pending_questions"] = pending,
            ["decisions"] = MapObjects(decisions.Values.OrderBy(d => Str(d["decision_id"]), StringComparer.Ordinal)) };
    }
}
