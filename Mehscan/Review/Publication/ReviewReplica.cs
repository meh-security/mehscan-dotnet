using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Turso;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static TursoSession CreateTursoSession(string remote, TimeSpan? timeout = null) =>
        new(remote, Environment.GetEnvironmentVariable("MEHSCAN_TURSO_AUTH_TOKEN"), timeout);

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
        long pending = TursoReplica.PendingChanges(cmd, info);
        return new JsonObject { ["cdc_operations"] = pending, ["main_wal_size"] = TursoReplica.WalSize(cmd),
            ["revert_wal_size"] = File.Exists(revert) ? new FileInfo(revert).Length : 0, ["last_pull_unix_time"] = TursoReplica.Timestamp(info, "last_pull_unix_time"),
            ["last_push_unix_time"] = TursoReplica.Timestamp(info, "last_push_unix_time"), ["revision"] = TursoReplica.Revision(info),
            ["network_sent_bytes"] = 0, ["network_received_bytes"] = 0 };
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
