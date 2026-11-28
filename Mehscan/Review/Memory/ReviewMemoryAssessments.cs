using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject ReadMemoryContext(string root, string store, LocalSnapshot snapshot, string stream, string? batchId, bool export, JsonNode? comparison, bool withIds = false)
    {
        var batches = new JsonArray();
        var result = new JsonObject { ["authority"] = "retained_context", ["snapshot"] = snapshot.Id,
            ["inventory_fingerprint"] = snapshot.Inventory, ["batches"] = batches };
        if (!File.Exists(store))
        {
            Require(batchId == null, "Memory comparison requires an existing database");
            return result;
        }
        CheckStore(root, store + ".lock");
        try
        {
            using var guard = AcquireStoreLock(store + ".lock");
            CheckStore(root, store);
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = store, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            db.Open();
            using var tx = db.BeginTransaction(deferred: true);
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            long version = SchemaVersion(cmd);
            if (export) return ExportMemory(cmd, snapshot, stream, batchId!, version, comparison, withIds);
            if (batchId != null) return CompareMemory(cmd, snapshot, stream, batchId, version);
            if (version < 2) return result;
            Bind(cmd, """
                SELECT id, generation, native_attempt, attempt_status FROM assessment_batches
                WHERE snapshot_id=$p0 AND inventory_fingerprint=$p1 AND stream=$p2 AND generation=(
                    SELECT MAX(generation) FROM assessment_batches WHERE snapshot_id=$p0 AND inventory_fingerprint=$p1 AND stream=$p2)
                ORDER BY id
                """, snapshot.Id, snapshot.Inventory, stream);
            using (var rows = cmd.ExecuteReader())
                while (rows.Read()) batches.Add((JsonNode)new JsonObject { ["id"] = rows.GetString(0), ["generation"] = rows.GetInt64(1),
                    ["native_attempt"] = rows.GetString(2), ["attempt_status"] = rows.GetString(3) });
            foreach (var batch in batches) batch!["assessments"] = BatchAssessments(cmd, Str(batch["id"])!);
            tx.Commit();
            return result;
        }
        catch (SqliteException e) { throw new InvalidDataException($"Local memory database: {e.Message}", e); }
    }

    private static JsonArray BatchAssessments(SqliteCommand cmd, string batch, bool withIds = false)
    {
        var result = new JsonArray();
        var assessments = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        Bind(cmd, """
            SELECT a.id, a.decision_id, a.review_id, a.subject_key, a.basis_fingerprint, a.response_fingerprint, a.verdict, a.confidence, a.summary
            FROM batch_assessments b JOIN assessments a ON a.id=b.assessment_id WHERE b.batch_id=$p0 ORDER BY a.review_id
            """, batch);
        using (var rows = cmd.ExecuteReader())
            while (rows.Read())
            {
                var assessment = new JsonObject();
                for (int i = withIds ? 0 : 1; i < rows.FieldCount; i++) assessment[rows.GetName(i)] = rows.GetString(i);
                assessment["questions"] = new JsonArray();
                assessment["evidence"] = new JsonArray();
                assessments.Add(rows.GetString(0), assessment);
                result.Add((JsonNode)assessment);
            }
        if (result.Count == 0) return result;
        Bind(cmd, """
            SELECT q.assessment_id,q.kind,q.question FROM batch_assessments b JOIN assessment_questions q ON q.assessment_id=b.assessment_id
            WHERE b.batch_id=$p0 ORDER BY b.assessment_id,q.kind,q.ordinal
            """, batch);
        using (var rows = cmd.ExecuteReader())
            while (rows.Read())
                assessments[rows.GetString(0)]["questions"]!.AsArray().Add((JsonNode)new JsonObject { ["kind"] = rows.GetString(1), ["text"] = rows.GetString(2) });
        Bind(cmd, """
            SELECT e.assessment_id,e.kind,e.reference,e.path,e.start_line,e.end_line,e.start_byte,e.end_byte,e.excerpt_sha256
            FROM batch_assessments b JOIN assessment_evidence e ON e.assessment_id=b.assessment_id
            WHERE b.batch_id=$p0 ORDER BY b.assessment_id,e.kind,e.reference
            """, batch);
        using (var rows = cmd.ExecuteReader())
            while (rows.Read())
                assessments[rows.GetString(0)]["evidence"]!.AsArray().Add((JsonNode)new JsonObject { ["kind"] = rows.GetString(1), ["reference"] = rows.GetString(2),
                    ["path"] = rows.GetString(3), ["start_line"] = rows.GetInt64(4), ["end_line"] = rows.GetInt64(5),
                    ["start_byte"] = rows.GetInt64(6), ["end_byte"] = rows.GetInt64(7), ["excerpt_sha256"] = rows.IsDBNull(8) ? null : rows.GetString(8) });
        return result;
    }
}
