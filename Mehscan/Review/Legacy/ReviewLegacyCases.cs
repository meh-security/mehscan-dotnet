using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static partial class LegacyMemory
    {
        private static void ProjectCase(SqliteCommand stage, string record, JsonObject payload, Dictionary<string,string> references)
        {
            var result = payload["result"] as JsonObject ?? throw new InvalidDataException("Legacy case has no result");
            var c = payload["case"];
            var remainder = new JsonObject { ["case_artifact_version"] = Copy(payload["case_artifact_version"]), ["status"] = Copy(result["status"]), ["archive_record"] = record };
            Insert(stage, "case_records", false, record, Digest(Packed(payload)), StringAt(c, "id") ?? StringAt(result, "case_id"),
                StringAt(c,"owner_path"), Packed(At(c,"actor")), Packed(At(c,"conditions")), Packed(remainder));
            foreach (var (field, reference) in references) Insert(stage, "case_attachments", false, record, field, reference);
            var questions = Items(payload["questions"]);
            for (int i = 0; i < questions.Count; i++)
            {
                var q = questions[i];
                if (StringAt(q,"id") is not {} check || StringAt(q,"question") is not {} text) continue;
                string id = Digest(Packed(q));
                Insert(stage, "assessment_questions", true, id, check, text, StringAt(q,"route"), StringAt(q,"task_kind"), StringAt(q,"scope"), StringAt(q,"acceptance"), "{}");
                Insert(stage, "case_record_questions", false, record, i, id);
            }
            foreach (string section in new[] { "proofs", "inspected", "prior_inspected" })
                Ranges(section, -1, Items(result[section]));
            var draft = result["draft"];
            var checks = Items(At(draft, "work_checks"));
            for (int i = 0; i < checks.Count; i++)
            {
                var row = checks[i];
                var (rest, flags) = Split(row, "check_id", "status", "summary", "next_deciding_fact");
                Ranges("check-evidence", i, Items(At(row,"evidence")));
                Take(rest, "evidence", out _);
                Insert(stage, "check_decisions", false, record, i, StringAt(row,"check_id"), StringAt(row,"status"), StringAt(row,"summary"),
                    StringAt(row,"next_deciding_fact"), flags, Packed(rest));
            }
            var responses = Items(At(draft, "results"));
            for (int i = 0; i < responses.Count; i++)
            {
                var row = responses[i];
                var (rest, flags) = Split(row, "review_id", "decision");
                Ranges("native-evidence", i, Items(At(row, "evidence")));
                Take(rest, "evidence", out _);
                Insert(stage, "native_decisions", false, record, i, StringAt(row, "review_id"), StringAt(row, "decision"), flags, Packed(rest));
            }
            var proposals = Items(draft is JsonObject obj && obj.TryGetPropertyValue("proposals", out var p) ? p : result["proposals"]);
            for (int i = 0; i < proposals.Count; i++)
            {
                var row = proposals[i];
                var (rest, flags) = Split(row, "key", "question");
                int assessmentFlags = 0;
                JsonObject details = new();
                string? decision = null;
                if (Take(rest, "assessment", out var assessment))
                {
                    (details, assessmentFlags) = Split(assessment, "decision");
                    assessmentFlags |= 2;
                    decision = StringAt(assessment, "decision");
                }
                Ranges("finding-anchor", i, [At(row,"anchor")]);
                Ranges("finding-evidence", i, Items(At(row,"evidence")));
                Take(rest, "anchor", out _); Take(rest, "evidence", out _);
                Insert(stage, "finding_decisions", false, record, i, StringAt(row,"key"), StringAt(row,"question"), decision, assessmentFlags, Packed(details), flags, Packed(rest));
            }

            void Ranges(string section, int owner, IEnumerable<JsonNode?> rows)
            {
                int ordinal = -1;
                foreach (var row in rows)
                {
                    ordinal++;
                    if (StringAt(row, "path") is not {} path || Integer(At(row,"start_line")) is not {} start || Integer(At(row,"end_line")) is not {} end) continue;
                    string id = Digest(Packed(row));
                    var (rest, _) = Split(row, "path", "start_line", "end_line");
                    foreach (string key in new[] { "quote", "text" })
                        if (Take(rest, key, out var value) && AsText(value) is {} excerpt) rest[key + "_sha256"] = Digest(excerpt);
                    Insert(stage, "evidence_ranges", true, id, path, start, end, null, null, StringAt(row, "source_sha256"), Packed(rest));
                    Insert(stage, "case_evidence", false, record, section, owner, ordinal, id);
                }
            }
        }
    }
}
