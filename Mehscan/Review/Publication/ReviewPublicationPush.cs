using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed record PublicationChange(long Id, PublicationTable Table, long RowId);
    private const string RemoteAck = "SELECT pull_gen,change_id FROM turso_sync_last_change_id WHERE client_id=?1";

    internal static JsonObject PushPublications(string root, string replica, string remote, string key)
    {
        root = BoundRoot(root);
        replica = Path.GetFullPath(replica);
        ValidateRemote(remote);
        Require(!IsLocalFolderKey(key), "Memory sync requires a shared repository key");
        CheckStore(root, replica);
        CheckStore(root, replica + ".lock");
        using var guard = AcquireStoreLock(replica + ".lock");
        BindReplica(root, replica, remote, key, bootstrap: false);
        var watch = Stopwatch.StartNew();
        return ReadReplica(root, replica, key, (cmd, info, tables) =>
        {
            Require(tables.Count != 0, "Replica contains no Mehscan publications to push");
            using var session = new TursoSession(remote);
            string client = Text(info, "client_unique_id");
            Bind(cmd, "SELECT COALESCE((SELECT pull_gen FROM turso_sync_last_change_id WHERE client_id=$p0),0)", client);
            long generation = (long)cmd.ExecuteScalar()!;
            int? confirmed = null;
            try
            {
                var data = session.Query([new("SELECT repository_key,version FROM upstream_repository WHERE singleton=1"), new(RemoteAck, client)]);
                Require(data[0].GetArrayLength() == 1 && Equals(TursoSession.Value(data[0][0][0]), key) && Equals(TursoSession.Value(data[0][0][1]), 1L),
                    "Upstream belongs to another repository or uses an unsupported schema");
                bool hasAck = data[1].GetArrayLength() != 0;
                long priorGeneration = hasAck ? (long)TursoSession.Value(data[1][0][0]) : 0;
                long priorId = hasAck ? (long)TursoSession.Value(data[1][0][1]) : 0;
                Require(priorGeneration <= generation, "Upstream has a newer replica generation");
                long floor = generation == priorGeneration ? priorId : 0;
                var changes = PendingPublications(cmd, floor);
                long last = floor;
                if (changes.Count > 0)
                {
                    last = changes[^1].Id;
                    var writes = new List<TursoSession.Statement> { new("CREATE TEMP TABLE mehscan_publication_check(ok INTEGER NOT NULL CHECK(ok=1))"),
                        CheckPublication("EXISTS(SELECT 1 FROM upstream_repository WHERE singleton=1 AND repository_key=?1 AND version=1)", key) };
                    writes.Add(hasAck ? CheckPublication("EXISTS(SELECT 1 FROM turso_sync_last_change_id WHERE client_id=?1 AND pull_gen=?2 AND change_id=?3)", client, priorGeneration, priorId) :
                        CheckPublication("NOT EXISTS(SELECT 1 FROM turso_sync_last_change_id WHERE client_id=?1)", client));
                    foreach (var change in changes) AddPublicationRow(cmd, writes, change);
                    writes.Add(new("""
                        INSERT INTO turso_sync_last_change_id(client_id,pull_gen,change_id) VALUES (?1,?2,?3)
                        ON CONFLICT(client_id) DO UPDATE SET pull_gen=excluded.pull_gen,change_id=excluded.change_id
                        """, client, generation, last));
                    writes.Add(new("DROP TABLE temp.mehscan_publication_check"));
                    session.Commit(writes);
                }
                var metadata = JsonObject.Create(info)!;
                metadata["last_pushed_pull_gen_hint"] = generation;
                metadata["last_pushed_replay_floor_change_id_hint"] = floor;
                metadata["last_pushed_change_id_hint"] = last;
                metadata["last_push_unix_time"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                SaveProjectFile(replica + "-info", JsonSerializer.SerializeToUtf8Bytes(metadata, OutputContext.Default.JsonObject), true);
                info = JsonSerializer.SerializeToElement(metadata, OutputContext.Default.JsonObject);
            }
            catch (Exception error) when (error is HttpRequestException or IOException or InvalidDataException or OperationCanceledException or JsonException)
            {
                try { confirmed = ConfirmPublications(cmd, tables, session, key); }
                catch (Exception failure) when (failure is HttpRequestException or IOException or InvalidDataException or OperationCanceledException or JsonException)
                { throw new InvalidDataException($"{error.Message}; could not confirm publications upstream: {failure.Message}", error); }
            }
            var stats = ReplicaStats(root, replica, cmd, info);
            stats["network_sent_bytes"] = session.Sent;
            stats["network_received_bytes"] = session.Received;
            return new JsonObject { ["status"] = "pushed", ["reconciled"] = confirmed != null, ["confirmed_publications"] = confirmed,
                ["elapsed_ms"] = watch.ElapsedMilliseconds, ["sync"] = stats };
        });
    }

    private static List<PublicationChange> PendingPublications(SqliteCommand cmd, long floor)
    {
        Bind(cmd, """
            SELECT change_id, change_type, table_name, id FROM turso_cdc WHERE change_id>$p0 AND change_type!=2
             AND (table_name='sqlite_schema' OR (table_name NOT GLOB 'sqlite_*' AND table_name NOT GLOB '__turso_internal_*'
             AND table_name NOT IN ('turso_sync_last_change_id','turso_cdc','turso_cdc_version'))) ORDER BY change_id
            """);
        cmd.Parameters.AddWithValue("$p0", floor);
        using var rows = cmd.ExecuteReader();
        var changes = new List<PublicationChange>();
        while (rows.Read())
        {
            var table = PublicationLayout.SingleOrDefault(t => t.Name == rows.GetString(2));
            Require(table != null && table.Name != "upstream_repository" && rows.GetInt64(1) is 0 or 1, "Replica contains changes outside the publication tables");
            changes.Add(new(rows.GetInt64(0), table!, rows.GetInt64(3)));
        }
        return changes;
    }

    private static TursoSession.Statement CheckPublication(string condition, params object?[] args) =>
        new($"INSERT INTO temp.mehscan_publication_check VALUES ({condition})", args);

    private static void AddPublicationRow(SqliteCommand cmd, List<TursoSession.Statement> steps, PublicationChange change)
    {
        var table = change.Table;
        var args = PublicationValues(cmd, change);
        var columns = table.Columns.Split(',');
        string parameters = string.Join(',', columns.Select((_, i) => "?" + (i + 1)));
        steps.Add(new($"INSERT INTO {table.Name} ({table.Columns}) VALUES ({parameters}) ON CONFLICT DO NOTHING", args));
        string same = string.Join(" AND ", columns.Select((column, i) => column + " IS ?" + (i + 1)));
        steps.Add(CheckPublication($"EXISTS(SELECT 1 FROM {table.Name} WHERE {same})", args));
    }

    private static object?[] PublicationValues(SqliteCommand cmd, PublicationChange change)
    {
        Bind(cmd, $"SELECT {change.Table.Columns} FROM {change.Table.Name} WHERE rowid=$p0");
        cmd.Parameters.AddWithValue("$p0", change.RowId);
        using var row = cmd.ExecuteReader();
        Require(row.Read(), "A staged publication row is missing");
        var args = new object?[row.FieldCount];
        for (int i = 0; i < args.Length; i++) args[i] = row.IsDBNull(i) ? null : row.GetValue(i);
        return args;
    }

    private static int ConfirmPublications(SqliteCommand cmd, HashSet<string> local, TursoSession session, string key)
    {
        var schema = session.Query([new("SELECT name FROM sqlite_schema WHERE type='table'"), new("SELECT repository_key,version FROM upstream_repository WHERE singleton=1")]);
        Require(schema[1].GetArrayLength() == 1 && Equals(TursoSession.Value(schema[1][0][0]), key) && Equals(TursoSession.Value(schema[1][0][1]), 1L),
            "Upstream repository metadata differs");
        var peer = schema[0].EnumerateArray().Select(row => (string)TursoSession.Value(row[0])).ToHashSet(StringComparer.Ordinal);
        Require(PublicationTables.All(peer.Contains), "Upstream publication schema is incomplete");
        Bind(cmd, "SELECT id FROM assessment_batches ORDER BY id");
        var ids = new List<string>();
        using (var batches = cmd.ExecuteReader()) while (batches.Read()) ids.Add(batches.GetString(0));
        Require(ids.Count > 0, "Replica contains no publications to confirm");
        foreach (var group in ids.Chunk(64))
        {
            var prefix = "WITH batches(id) AS (VALUES " + string.Join(',', group.Select((_, i) => "($p" + i + ")")) +
                "), selected AS (SELECT assessment_id FROM batch_assessments WHERE batch_id IN (SELECT id FROM batches)) ";
            var layout = PublicationLayout.Where(t => t.Filter.Length != 0 && (local.Contains(t.Name) || peer.Contains(t.Name))).ToArray();
            string Sql(PublicationTable t) => prefix + $"SELECT {t.Columns} FROM {t.Name} WHERE {t.Filter} ORDER BY {t.Columns}";
            var results = session.Query(layout.Select(t => peer.Contains(t.Name) ? new TursoSession.Statement(Sql(t), group) : new("SELECT 1 WHERE 0")).ToArray());
            for (int i = 0; i < layout.Length; i++)
            {
                var table = layout[i];
                if (!local.Contains(table.Name)) { Require(results[i].GetArrayLength() == 0, "Upstream publication content differs"); continue; }
                Bind(cmd, Sql(table), group);
                using var rows = cmd.ExecuteReader();
                foreach (var row in results[i].EnumerateArray())
                {
                    Require(rows.Read(), "Upstream publication has additional rows");
                    for (int j = 0; j < rows.FieldCount; j++)
                        Require(Equals(rows.GetValue(j), TursoSession.Value(row[j])), "Upstream publication content differs");
                }
                Require(!rows.Read(), "Upstream publication is missing retained rows");
            }
        }
        return ids.Count;
    }
}
