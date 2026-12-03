using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private enum CaseValue { Text, NullableText, Count, Json, Artifact }
    private sealed record CaseField(string Name, CaseValue Format = CaseValue.Text);
    private sealed record CaseTable(string Section, string Table, string Script, string Order, CaseField[] Fields, bool Scoped = false);

    // These are the record families of the exchange format. Database names and SQL fragments never come from the archive.
    private static readonly CaseTable[] CaseTables =
    [
        new("sarif", "review_sarif_artifacts", "leads", "sha256", [new("sha256"), new("original", CaseValue.Artifact), new("result_count", CaseValue.Count)]),
        new("lead_matches", "review_lead_matches", "lead-matches", "source_fingerprint,stream,batch_id",
            [new("source_fingerprint"), new("stream"), new("batch_id"), new("artifact_sha256"), new("receipt_json", CaseValue.Json)]),
        new("models", "review_threat_model_revisions", "models", "model_id,revision",
            [new("model_id"), new("revision"), new("parent_revision", CaseValue.NullableText), new("sha256"), new("source_fingerprint"), new("original", CaseValue.Artifact), new("is_head", CaseValue.Count)]),
        new("deployment_artifacts", "review_threat_model_artifacts", "models", "sha256", [new("sha256"), new("original", CaseValue.Artifact)]),
        new("check_revisions", "review_threat_check_revisions", "models", "model_id,check_id,revision", [new("model_id"), new("check_id"), new("revision")]),
        new("model_decisions", "review_threat_model_decisions", "models", "rowid",
            [new("deployment"), new("model_id"), new("check_id"), new("decision_id"), new("receipt_json", CaseValue.Json)]),
        new("source_ranges", "review_threat_model_source_ranges", "models", "file_sha256,first_line,last_line",
            [new("file_sha256"), new("first_line", CaseValue.Count), new("last_line", CaseValue.Count), new("range_sha256")]),
        new("knowledge", "review_knowledge", "knowledge", "item_id,revision_id",
            [new("item_id"), new("revision_id"), new("revision_json", CaseValue.Json), new("is_head", CaseValue.Count)]),
        new("detection_feedback", FeedbackTable, "feedback", "feedback_id",
            [new("stream"), new("deployment"), new("feedback_id"), new("receipt_json", CaseValue.Json)], Scoped: true)
    ];

    private static JsonObject EmptyCaseRecords() => new(CaseTables.Where(t => !t.Scoped)
        .Select(t => KeyValuePair.Create(t.Section, (JsonNode?)new JsonArray())));

    private static JsonObject ReadCaseRecords(SqliteCommand cmd, string repository, string stream, string? deployment)
    {
        var records = EmptyCaseRecords();
        foreach (var table in CaseTables)
        {
            var data = new JsonArray();
            if (!HasMemoryTable(cmd, table.Table)) continue;
            string columns = string.Join(',', table.Fields.Select(f => f.Name));
            string select = $"SELECT {columns} FROM {table.Table} WHERE repository_id=$p0";
            if (table.Scoped) Bind(cmd, $"{select} AND stream=$p1 AND deployment=$p2 ORDER BY {table.Order}", repository, stream, deployment ?? "");
            else Bind(cmd, $"{select} ORDER BY {table.Order}", repository);
            using var rows = cmd.ExecuteReader();
            while (rows.Read())
            {
                var row = new JsonObject();
                for (int i = 0; i < table.Fields.Length; i++)
                {
                    var field = table.Fields[i];
                    row[field.Name] = field.Format switch
                    {
                        CaseValue.Artifact => Convert.ToBase64String((byte[])rows.GetValue(i)),
                        CaseValue.Count => JsonValue.Create(rows.GetInt64(i)),
                        CaseValue.Json => JsonNode.Parse(rows.GetString(i)),
                        _ => rows.IsDBNull(i) ? null : rows.GetString(i)
                    };
                }
                data.Add((JsonNode)row);
            }
            if (!table.Scoped || data.Count > 0) records[table.Section] = data;
        }
        return records;
    }

    private static void RestoreCaseRecords(SqliteCommand cmd, string repository, JsonObject records)
    {
        foreach (string script in CaseTables.Where(t => records.ContainsKey(t.Section)).Select(t => t.Script).Distinct(StringComparer.Ordinal)) InstallMemorySql(cmd, script);
        foreach (var table in CaseTables)
        {
            if (!records.ContainsKey(table.Section)) continue;
            string columns = string.Join(',', table.Fields.Select(f => f.Name));
            string placeholders = string.Join(',', Enumerable.Range(0, table.Fields.Length + 1).Select(i => "$c" + i.ToString(CultureInfo.InvariantCulture)));
            using var insert = cmd.Connection!.CreateCommand();
            insert.Transaction = cmd.Transaction;
            insert.CommandText = $"INSERT INTO {table.Table} (repository_id,{columns}) VALUES ({placeholders})";
            insert.Parameters.AddWithValue("$c0", repository);
            for (int i = 1; i <= table.Fields.Length; i++) insert.Parameters.AddWithValue("$c" + i.ToString(CultureInfo.InvariantCulture), DBNull.Value);
            insert.Prepare();
            foreach (var row in Objects(records[table.Section]))
            {
                for (int i = 0; i < table.Fields.Length; i++)
                {
                    var field = table.Fields[i];
                    var value = row[field.Name];
                    insert.Parameters[i + 1].Value = field.Format switch
                    {
                        CaseValue.Artifact => Convert.FromBase64String(Str(value)!),
                        CaseValue.Count => checked((long)Num(value)!.Value),
                        CaseValue.Json => WireJson(value!),
                        _ => (object?)Str(value) ?? DBNull.Value
                    };
                }
                insert.ExecuteNonQuery();
            }
        }
    }
}
