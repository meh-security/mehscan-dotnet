using Microsoft.Data.Sqlite;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static partial class LegacyMemory
    {
        private static JsonNode? At(JsonNode? node, string key) => (node as JsonObject)?[key];
        private static string? AsText(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
        private static string? StringAt(JsonNode? n, string key) => AsText(At(n, key));
        private static long? Integer(JsonNode? n) => n is JsonValue v && v.TryGetValue<long>(out var result) ? result : null;
        private static JsonArray Items(JsonNode? node) => node as JsonArray ?? [];
        private static string Packed(JsonNode? node) => node == null ? "null" : WireJson(node);

        // The archive's ordered JSON map moves the last property into a removed slot.
        // Digests include the resulting member order, including in residual records.
        private static bool Take(JsonObject obj, string key, out JsonNode? removed)
        {
            if (!obj.TryGetPropertyValue(key, out removed, out int index)) return false;
            int last = obj.Count - 1;
            var tail = obj.GetAt(last);
            obj.RemoveAt(last);
            if (index != last)
            {
                obj.RemoveAt(index);
                obj.Insert(index, tail.Key, tail.Value);
            }
            return true;
        }

        private static void Insert(SqliteCommand cmd, string table, bool ignoreDuplicate, params object?[] values)
        {
            cmd.CommandText = $"INSERT INTO {table} VALUES ({Parameters(values.Length)})" + (ignoreDuplicate ? " ON CONFLICT(id) DO NOTHING" : "");
            cmd.Parameters.Clear();
            for (int i = 0; i < values.Length; i++) cmd.Parameters.AddWithValue("$p" + i, values[i] ?? DBNull.Value);
            cmd.ExecuteNonQuery();
        }

        private static void Stage(SqliteCommand cmd, params string[] names)
        {
            foreach (var t in Tables.Where(t => names.Contains(t.Name))) Execute(cmd, t.StagingSchema);
        }

        private static void Normalize(SqliteCommand source, SqliteCommand stage, string archive, string destination, string? pack)
        {
            if (!Exists(source, "case_records") && Exists(source, "case_reviews"))
            {
                Stage(stage, "case_records", "assessment_questions", "case_record_questions", "check_decisions", "native_decisions",
                    "finding_decisions", "evidence_ranges", "case_evidence", "case_attachments");
                using var artifacts = Query(source, "SELECT DISTINCT artifact FROM case_reviews ORDER BY artifact").GetEnumerator();
                if (artifacts.MoveNext())
                {
                    // Keep the archive cursor and all artifact metadata in the same read transaction.
                    using var metadata = source.Connection!.CreateCommand();
                    metadata.Transaction = source.Transaction;
                    using var objects = LegacyObjects.Open(metadata, archive, destination, pack);
                    do
                    {
                        string id = (string)artifacts.Current[0];
                        var (payload, references) = objects.ReadCase(id);
                        ProjectCase(stage, id, payload, references);
                    } while (artifacts.MoveNext());
                }
            }
            if (Query(source, "PRAGMA table_info(validity_observations)").Any(r => (string)r[1] == "body"))
                NormalizeValidity(source, stage);
            if (Exists(source, "questions") && !Exists(source, "question_details"))
            {
                Stage(stage, "questions", "question_details");
                foreach (var row in Query(source, "SELECT id,repository,body FROM questions ORDER BY id"))
                {
                    var q = Parse((string)row[2]);
                    string[] keys = ["subject", "kind", "boundary", "scope", "schema"];
                    if (q is JsonObject obj && keys.All(k => StringAt(q, k) != null) && obj.ContainsKey("operands") && obj.ContainsKey("conditions"))
                    {
                        Insert(stage, "question_details", false, row[0], StringAt(q,"subject"), StringAt(q,"kind"), StringAt(q,"boundary"),
                            StringAt(q,"scope"), StringAt(q,"schema"), Packed(q["operands"]), Packed(q["conditions"]));
                        row[2] = "{}";
                    }
                    Insert(stage, "questions", false, row);
                }
            }
            if (Exists(source, "answers") && !Exists(source, "answer_details"))
            {
                Stage(stage, "answers", "answer_details", "answer_evidence");
                foreach (var row in Query(source, "SELECT id,question,snapshot,body,created FROM answers ORDER BY id"))
                {
                    var a = Parse((string)row[3]);
                    if (a is JsonObject answer && StringAt(a, "outcome") is {} outcome && StringAt(a, "summary") is {} summary &&
                        StringAt(a, "provenance") is {} provenance && a["evidence"] is JsonArray proofs)
                    {
                        Insert(stage, "answer_details", false, row[0], Digest(Packed(a)), outcome, summary, provenance,
                            Packed(a["contract"]), Packed(a["conditions"]), Packed(a["gaps"]), answer.ContainsKey("notes") ? Packed(a["notes"]) : null);
                        for (int i = 0; i < proofs.Count; i++)
                        {
                            var p = proofs[i];
                            if (StringAt(p, "path") is not {} path || Integer(At(p, "start_line")) is not {} start ||
                                Integer(At(p, "end_line")) is not {} end || StringAt(p, "artifact") is not {} artifact)
                                throw new InvalidDataException("Incomplete legacy answer coordinates");
                            var (rest, _) = Split(p, "path", "start_line", "end_line", "artifact", "quote");
                            Insert(stage, "answer_evidence", false, row[0], i, path, start, end, artifact, Packed(rest));
                        }
                        row[3] = "{}";
                    }
                    Insert(stage, "answers", false, row);
                }
            }
        }

        private static void NormalizeValidity(SqliteCommand source, SqliteCommand stage)
        {
            Stage(stage, "validity_values", "validity_observations", "validity_inputs");
            string Value(string body)
            {
                string id = Digest(Packed(new JsonArray("observation-value/v1", body)));
                Insert(stage, "validity_values", true, id, body);
                return id;
            }
            foreach (var row in Query(source, "SELECT fact,snapshot,value_hash,body FROM validity_observations ORDER BY fact,snapshot"))
            {
                row[3] = Value((string)row[3]);
                Insert(stage, "validity_observations", false, row);
            }
            foreach (var row in Query(source, "SELECT review,fact,role,value_hash,basis FROM validity_inputs ORDER BY review,fact,role"))
            {
                string basis = (string)row[4];
                var node = Parse(basis);
                if (node is JsonObject { Count: 2 } && StringAt(node, "fact") is {} fact && StringAt(node, "observation_snapshot") is {} snap)
                {
                    Bind(stage, "SELECT value_id FROM validity_observations WHERE fact=$p0 AND snapshot=$p1", fact, snap);
                    row[4] = stage.ExecuteScalar() ?? throw new InvalidDataException("Missing legacy dependency observation");
                }
                else row[4] = Value(basis);
                Insert(stage, "validity_inputs", false, row);
            }
        }

        private static (JsonObject Remaining, int Mask) Split(JsonNode? row, params string[] keys)
        {
            if (row?.DeepClone() is not JsonObject rest) throw new InvalidDataException("Expected a legacy record");
            int flags = 0;
            for (int i = 0; i < keys.Length; i++)
                if (Take(rest, keys[i], out _)) flags |= 1 << i;
            return (rest, flags);
        }
    }
}
