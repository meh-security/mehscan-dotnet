using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static JsonObject InspectReplica(string root, string replica, string remote, string key, string? inventory, string? stream)
    {
        root = BoundRoot(root);
        replica = Path.GetFullPath(replica);
        ValidateRemote(remote);
        Require(!IsLocalFolderKey(key), "Memory sync requires a shared repository key");
        LocalSnapshot? snapshot = null;
        if (inventory != null)
        {
            var cache = BoundProjectInventory(root, inventory, out string fingerprint);
            snapshot = CaptureSources(root, cache, fingerprint);
            Require(Str(snapshot.Repository["repository_key"]) == key, "Memory sync inventory belongs to a different repository");
        }
        CheckStore(root, replica);
        CheckStore(root, replica + ".lock");
        using var guard = AcquireStoreLock(replica + ".lock");
        BindReplica(root, replica, remote, key, bootstrap: false);
        return ReadReplica(root, replica, key, (cmd, info, tables) =>
        {
            if (snapshot != null) return PublicationContext(cmd, tables, key, snapshot.RepositoryId, snapshot.Id, snapshot.Inventory, stream!, CancellationToken.None);
            return new() { ["status"] = "ready", ["initialized"] = tables.Count != 0, ["sync"] = ReplicaStats(root, replica, cmd, info) };
        });
    }

    private static JsonObject ReplicaStats(string root, string replica, SqliteCommand cmd, JsonElement info)
    {
        string revert = replica + "-wal-revert";
        CheckStore(root, revert);
        long pending = PendingReplicaChanges(cmd, info);
        // Inspect the committed WAL end on the private copy. The physical file can contain old frames after a reset.
        Bind(cmd, "PRAGMA wal_checkpoint(PASSIVE)");
        using var checkpoint = cmd.ExecuteReader();
        Require(checkpoint.Read(), "Missing replica WAL state");
        long frames = checkpoint.GetInt64(1);
        return new JsonObject { ["cdc_operations"] = pending, ["main_wal_size"] = frames <= 0 ? 0 : 24 + 4120 * frames,
            ["revert_wal_size"] = File.Exists(revert) ? new FileInfo(revert).Length : 0, ["last_pull_unix_time"] = Timestamp(info, "last_pull_unix_time"),
            ["last_push_unix_time"] = Timestamp(info, "last_push_unix_time"), ["revision"] = ReplicaRevision(info),
            ["network_sent_bytes"] = 0, ["network_received_bytes"] = 0 };
    }

    private static long? Timestamp(JsonElement info, string field)
    {
        if (!info.TryGetProperty(field, out var n) || n.ValueKind == JsonValueKind.Null) return null;
        if (n.ValueKind != JsonValueKind.Number || !n.TryGetInt64(out long value)) throw new InvalidDataException($"Invalid replica timestamp {field}");
        return value;
    }

    private static string? ReplicaRevision(JsonElement info)
    {
        if (!info.TryGetProperty("synced_revision", out var revision) || revision.ValueKind == JsonValueKind.Null) return null;
        if (Text(revision, "type") == "v1") return Text(revision, "revision");
        Require(Text(revision, "type") == "legacy", "Unsupported replica revision");
        var frame = Field(revision, "synced_frame_no");
        return $"generation={Field(revision, "generation")},synced_frame_no={(frame.ValueKind == JsonValueKind.Null ? "None" : $"Some({frame})")}";
    }

    private static void BindReplica(string root, string replica, string remote, string key, bool bootstrap)
    {
        string binding = replica + ".binding";
        CheckStore(root, binding);
        string expected = Digest(WireJson(new JsonArray("mehscan-upstream/v1", remote, key)));
        if (File.Exists(binding))
        {
            string marker = File.ReadAllText(binding);
            if (marker != expected) RecoverReplicaRefresh(root, replica, expected, marker);
        }
        else
        {
            Require(bootstrap && !File.Exists(replica), "use memory sync init or pull with a new dedicated replica file");
            SaveProjectFile(binding, Encoding.UTF8.GetBytes(expected), false);
        }
        Require(bootstrap || File.Exists(replica), "replica data is unavailable; run memory sync pull");
    }

    private static long PendingReplicaChanges(SqliteCommand cmd, JsonElement info)
    {
        var hint = Field(info, "last_pushed_change_id_hint");
        if (hint.ValueKind != JsonValueKind.Number || !hint.TryGetInt64(out long pushed)) throw new InvalidDataException("Invalid replica change watermark");
        Bind(cmd, """
            SELECT COUNT(*) FROM turso_cdc WHERE change_id>$p0 AND change_type!=2 AND (table_name='sqlite_schema'
             OR (table_name NOT GLOB 'sqlite_*' AND table_name NOT GLOB '__turso_internal_*'
                 AND table_name NOT IN ('turso_sync_last_change_id','turso_cdc','turso_cdc_version')))
            """);
        cmd.Parameters.AddWithValue("$p0", pushed);
        return (long)cmd.ExecuteScalar()!;
    }

    // Run with the replica lock held. SQLite may rebuild its shared-memory index and recover a WAL on open.
    // Only open a private copy so SDK-owned files and unpublished records remain intact.
    private static T ReadReplica<T>(string root, string replica, string key, Func<SqliteCommand, JsonElement, HashSet<string>, T> read)
    {
        string metadata = replica + "-info";
        CheckStore(root, metadata);
        Require(File.Exists(metadata), "missing replica metadata");
        var info = Read(metadata);
        Require(info.ValueKind == JsonValueKind.Object, "Invalid replica metadata");
        string scratch = Path.Combine(Path.GetDirectoryName(replica)!, ".mehscan-context-" + Guid.NewGuid().ToString("N"));
        PrivateDirectory(scratch);
        try
        {
            string file = Path.Combine(scratch, "copy.db");
            File.Copy(replica, file);
            CheckStore(root, replica + "-wal");
            if (File.Exists(replica + "-wal")) File.Copy(replica + "-wal", file + "-wal");
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = file, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
            db.Open();
            using var cmd = db.CreateCommand();
            Execute(cmd, "PRAGMA trusted_schema=OFF");
            var tables = PublicationSchema(cmd, key);
            return read(cmd, info, tables);
        }
        finally { Directory.Delete(scratch, true); }
    }
}
