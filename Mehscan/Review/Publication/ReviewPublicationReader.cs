using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Turso;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    // Only known columns and fixed SQL enter the local projection. Keep remote schema text out of SQLite.
    private sealed record PublicationTable(string Name, string Columns, string Filter);
    private static readonly PublicationTable[] PublicationLayout = [
        new("upstream_repository", "singleton,repository_key,version", ""),
        new("assessment_batches", "id,repository_key,repository_id,snapshot_id,inventory_fingerprint,stream,publisher_label,attempt_status", "id IN (SELECT id FROM batches)"),
        new("publication_lineage", "publication_id,prepared_inventory", "publication_id IN (SELECT id FROM batches)"),
        new("review_resolutions", "publication_id,body", "publication_id IN (SELECT id FROM batches)"),
        new("batch_assessments", "batch_id,assessment_id", "batch_id IN (SELECT id FROM batches)"),
        new("assessments", "id,decision_id,review_id,subject_key,basis_fingerprint,response_fingerprint,verdict,confidence,summary", "id IN (SELECT assessment_id FROM selected)"),
        new("assessment_questions", "assessment_id,kind,ordinal,question", "assessment_id IN (SELECT assessment_id FROM selected)"),
        new("assessment_evidence", "assessment_id,kind,reference,path,start_line,end_line,start_byte,end_byte,excerpt_sha256", "assessment_id IN (SELECT assessment_id FROM selected)"),
        new("published_file_dependencies", "publication_id,assessment_id,snapshot_id,role,path", "publication_id IN (SELECT id FROM batches)"),
        new("published_inputs", "snapshot_id,path,sha256", "(snapshot_id,path) IN (SELECT snapshot_id,path FROM published_file_dependencies WHERE publication_id IN (SELECT id FROM batches))")
    ];

    private static (JsonObject Current, JsonObject? Baseline, bool Initialized) ReadPublishedContext(TursoSession session,
        string key, LocalSnapshot snapshot, string stream, string? baseline, string? baseInventory)
    {
        const string schemaSql = "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' AND name NOT GLOB 'turso_*' AND name NOT GLOB '__turso_internal_*' ORDER BY name";
        static HashSet<string> Schema(JsonElement rows) => rows.EnumerateArray().Select(r => (string)TursoSession.Value(r[0])).ToHashSet(StringComparer.Ordinal);
        var names = Schema(session.Query([new(schemaSql)])[0]);
        for (int attempt = 0; attempt < 2; attempt++)
        {
            if (names.Count > 0)
            {
                Require(names.Contains("upstream_repository"), "upstream is not a dedicated Mehscan publication database");
                Require(PublicationTables.All(names.Contains), "upstream publication schema is incomplete");
            }
            bool lineage = names.Contains("publication_lineage");
            string lineageSelection = lineage ? """
                 UNION SELECT b.snapshot_id,b.inventory_fingerprint FROM scoped b JOIN publication_lineage l ON l.publication_id=b.id
                 WHERE (b.snapshot_id=?4 AND l.prepared_inventory=?5) OR (b.snapshot_id=?6 AND l.prepared_inventory=?7)
                """ : "";
            string scope = $"""
                WITH scoped AS (SELECT id,snapshot_id,inventory_fingerprint FROM assessment_batches WHERE repository_key=?1 AND repository_id=?2 AND stream=?3
                  AND (snapshot_id=?4 OR snapshot_id=?6)),
                inventories AS (SELECT ?4 AS snapshot_id,?5 AS inventory_fingerprint UNION SELECT ?6,?7 {lineageSelection}),
                batches AS (SELECT b.id FROM scoped b JOIN inventories i ON b.snapshot_id=i.snapshot_id AND b.inventory_fingerprint=i.inventory_fingerprint),
                selected AS (SELECT assessment_id FROM batch_assessments WHERE batch_id IN (SELECT id FROM batches))
                """;
            string[] args = [key, snapshot.RepositoryId, stream, snapshot.Id, snapshot.Inventory, baseline ?? snapshot.Id, baseInventory ?? snapshot.Inventory];
            var tables = PublicationLayout.Where(t => names.Contains(t.Name)).ToArray();
            var queries = new List<TursoSession.Statement> { new(schemaSql) };
            foreach (var t in tables)
            {
                string sql = $"SELECT {t.Columns} FROM {t.Name}";
                queries.Add(t.Filter.Length == 0 ? new(sql) : new(scope + "\n" + sql + " WHERE " + t.Filter, args));
            }
            var data = session.Query(queries);
            var observed = Schema(data[0]);
            if (!names.SetEquals(observed)) { names = observed; continue; }
            using var db = new SqliteConnection("Data Source=:memory:;Pooling=False");
            db.Open();
            using var tx = db.BeginTransaction();
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            for (int i = 0; i < tables.Length; i++)
            {
                var t = tables[i];
                Execute(cmd, $"CREATE TABLE {t.Name} ({t.Columns})");
                int count = t.Columns.Count(',') + 1;
                Bind(cmd, $"INSERT INTO {t.Name} VALUES ({string.Join(',', Enumerable.Range(0,count).Select(n => "$p" + n))})", new string?[count]);
                cmd.Prepare();
                foreach (var row in data[i + 1].EnumerateArray())
                {
                    session.Cancellation.ThrowIfCancellationRequested();
                    Require(row.GetArrayLength() == count, "Invalid publication row");
                    for (int j = 0; j < count; j++) cmd.Parameters[j].Value = TursoSession.Value(row[j]);
                    cmd.ExecuteNonQuery();
                }
            }
            var verified = PublicationSchema(cmd, key);
            JsonObject Context(string snap, string inventory) => PublicationContext(cmd, verified, key, snapshot.RepositoryId, snap, inventory, stream, session.Cancellation);
            var current = Context(snapshot.Id, snapshot.Inventory);
            var prior = baseInventory == null ? null : new JsonObject { ["snapshot"] = baseline, ["inventory_fingerprint"] = baseInventory,
                ["context"] = Context(baseline!, baseInventory) };
            return (current, prior, verified.Count != 0);
        }
        throw new InvalidDataException("Upstream publication schema changed during refresh");
    }
}
