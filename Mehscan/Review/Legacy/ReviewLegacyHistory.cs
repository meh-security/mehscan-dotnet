using Microsoft.Data.Sqlite;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static partial class LegacyMemory
    {
        private static JsonObject History(SqliteCommand cmd, string origin, string? id)
        {
            Require(SchemaVersion(cmd) >= 3 && Exists(cmd, "legacy_imports"), "No legacy imports in this review memory");
            Bind(cmd, "SELECT digest FROM legacy_imports WHERE origin=$p0", origin);
            string digest = cmd.ExecuteScalar() as string ?? throw new InvalidDataException("Unknown legacy origin");
            var result = new JsonObject { ["authority"] = "historical_context", ["origin"] = origin, ["digest"] = digest };
            const string assessments = """
                SELECT r.id,r.snapshot,r.artifact,r.binding,r.closed,r.created,c.digest,c.subject,c.owner_path
                FROM legacy_case_reviews r JOIN legacy_case_records c ON c.origin=r.origin AND c.id=r.artifact
                WHERE r.origin=$p0
                """;
            if (id == null)
            {
                result["assessments"] = Rows(assessments + " ORDER BY r.created,r.id", origin);
                return result;
            }
            var rows = Rows(assessments + " AND r.id=$p1", origin, id);
            if (rows.Count != 1) throw new InvalidDataException("Unknown legacy assessment");
            var assessment = rows[0]!;
            string record = (string?)assessment["artifact"] ?? throw new InvalidDataException("Missing assessment artifact");
            result["assessment"] = assessment.DeepClone();
            result["checks"] = Rows("""
                SELECT d.check_id,q.question,d.status,d.summary,d.next_fact FROM legacy_check_decisions d
                LEFT JOIN legacy_case_record_questions l ON l.origin=d.origin AND l.record=d.record AND d.check_id=
                    (SELECT check_id FROM legacy_assessment_questions WHERE origin=l.origin AND id=l.question)
                LEFT JOIN legacy_assessment_questions q ON q.origin=l.origin AND q.id=l.question
                WHERE d.origin=$p0 AND d.record=$p1 ORDER BY d.ordinal
                """, origin, record);
            result["native_decisions"] = Rows("SELECT review_id,decision FROM legacy_native_decisions WHERE origin=$p0 AND record=$p1 ORDER BY ordinal", origin, record);
            result["findings"] = Rows("SELECT finding_key,question,decision FROM legacy_finding_decisions WHERE origin=$p0 AND record=$p1 ORDER BY ordinal", origin, record);
            result["evidence"] = Rows("""
                SELECT e.id,l.section,e.path,e.start_line,e.end_line,e.source_hash,e.text_artifact FROM legacy_case_evidence l
                JOIN legacy_evidence_ranges e ON e.origin=l.origin AND e.id=l.evidence
                WHERE l.origin=$p0 AND l.record=$p1 ORDER BY l.section,l.owner_ordinal,l.ordinal
                """, origin, record);
            result["dependencies"] = Rows("""
                SELECT i.fact,f.predicate,f.target,f.producer,i.role,i.value_hash,i.basis FROM legacy_validity_inputs i
                JOIN legacy_validity_facts f ON f.origin=i.origin AND f.id=i.fact WHERE i.origin=$p0 AND i.review=$p1 ORDER BY i.fact,i.role
                """, origin, id);
            if (Exists(cmd, "legacy_case_dependencies"))
                result["historical_dependencies"] = Rows("SELECT kind,target,role,fingerprint FROM legacy_case_dependencies WHERE origin=$p0 AND review=$p1 ORDER BY kind,target,role", origin, id);
            result["historical_candidates"] = Rows("""
                SELECT id,case_id,owner_path,proposal_key,status,origin_review,current_review FROM legacy_case_candidates
                WHERE origin=$p0 AND (origin_review=$p1 OR current_review=$p1) ORDER BY id
                """, origin, id);
            return result;

            JsonArray Rows(string sql, params string[] values)
            {
                Bind(cmd, sql, values);
                var output = new JsonArray();
                using var reader = cmd.ExecuteReader();
                while (reader.Read())
                {
                    var row = new JsonObject();
                    for (int i = 0; i < reader.FieldCount; i++)
                        row[reader.GetName(i)] = reader.GetValue(i) switch { DBNull => null, string s => (JsonNode)s, long n => n, double n => n,
                            _ => throw new InvalidDataException("Unexpected binary value in legacy history") };
                    output.Add((JsonNode)row);
                }
                return output;
            }
        }
    }
}
