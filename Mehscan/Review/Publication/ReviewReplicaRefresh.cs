using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private const string UserTableNames = "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' AND name NOT GLOB 'turso_*' AND name NOT GLOB '__turso_internal_*'";
    private const string SyncTable = "CREATE TABLE IF NOT EXISTS turso_sync_last_change_id (client_id TEXT PRIMARY KEY, pull_gen INTEGER, change_id INTEGER)";
    private static readonly string[] ReplicaSidecars = ["", "-wal", "-info", "-changes", "-wal-revert", "-shm", "-journal"];

    internal static JsonObject RefreshReplica(string root, string replica, string remote, string key, bool initialize)
    {
        root = BoundRoot(root);
        replica = Path.GetFullPath(replica);
        ValidateRemote(remote);
        Require(!IsLocalFolderKey(key), "Memory sync requires a shared repository key");
        CheckStore(root, replica);
        PrivateDirectory(Path.GetDirectoryName(replica)!);
        CheckStore(root, replica + ".lock");
        using var guard = AcquireStoreLock(replica + ".lock");
        BindReplica(root, replica, remote, key, bootstrap: true);
        return RefreshBoundReplica(root, replica, remote, key, initialize);
    }

    private static JsonObject RefreshBoundReplica(string root, string replica, string remote, string key, bool initialize)
    {
        foreach (string suffix in ReplicaSidecars) CheckStore(root, replica + suffix);
        bool exists = File.Exists(replica + "-info");
        if (!exists) Require(ReplicaSidecars.All(suffix => !File.Exists(replica + suffix) || new FileInfo(replica + suffix).Length == 0),
            "Missing metadata for existing replica files");
        JsonObject? prior = exists ? ReadReplica(root, replica, key, (_, info, _) => JsonObject.Create(info)!) : null;
        if (prior != null) Require(Str(prior["remote_pull_protocol"]) == "pages" && prior["partial_bootstrap_server_revision"] == null, "Expected a full Turso page replica");
        var watch = Stopwatch.StartNew();
        using var session = new TursoSession(remote);
        var (created, upgraded) = initialize ? InitializeUpstream(session, key) : (false, false);
        string? previous = Str(prior?["synced_revision"]?["type"]) == "v1" ? Str(prior?["synced_revision"]?["revision"]) : null;
        bool installed = ReplaceReplicaFiles(root, replica, remote, key, fresh =>
        {
            JsonObject? Build(string? from)
            {
                string? revision = session.DownloadSnapshot(fresh, from, path => RestorePageBaseline(replica, path, prior!));
                if (revision == null) return null;
                var meta = PreparePageSnapshot(root, replica, fresh, remote, key, revision, prior, out bool ready);
                Require(!initialize || ready, "Upstream did not confirm the publication schema");
                return meta;
            }

            JsonObject? metadata;
            try { metadata = Build(previous); }
            catch (Exception error) when (previous != null &&
                (error is InvalidDataException or EndOfStreamException or SqliteException or HttpRequestException
                {
                    StatusCode: HttpStatusCode.BadRequest or HttpStatusCode.Conflict or HttpStatusCode.Gone or HttpStatusCode.InternalServerError
                }))
            {
                // A peer may have lost its previous page history, or the local baseline may be unreadable.
                // Retry from a full page image while keeping the bound replica intact.
                foreach (string suffix in ReplicaSidecars) File.Delete(fresh + suffix);
                metadata = Build(null);
            }
            if (metadata == null) return false;
            SaveProjectFile(fresh + "-info", JsonSerializer.SerializeToUtf8Bytes(metadata, OutputContext.Default.JsonObject), false);
            return true;
        });
        bool changed = exists && installed;
        if (!installed)
        {
            prior!["last_pull_unix_time"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            SaveProjectFile(replica + "-info", JsonSerializer.SerializeToUtf8Bytes(prior, OutputContext.Default.JsonObject), true);
        }
        return ReadReplica(root, replica, key, (cmd, info, tables) =>
        {
            bool initialized = tables.Count != 0;
            if (initialize)
            {
                Require(initialized && tables.Contains("publication_lineage") && tables.Contains("review_resolutions"), "Replica did not receive the upstream publication schema");
                return new JsonObject { ["status"] = "initialized", ["initialized"] = true, ["created"] = created, ["upgraded"] = upgraded };
            }
            var stats = ReplicaStats(root, replica, cmd, info);
            stats["network_sent_bytes"] = session.Sent;
            stats["network_received_bytes"] = session.Received;
            return new() { ["status"] = "pulled", ["changed"] = changed, ["initialized"] = initialized, ["elapsed_ms"] = watch.ElapsedMilliseconds, ["sync"] = stats };
        });
    }

    private static bool ReplaceReplicaFiles(string root, string replica, string remote, string key, Func<string, bool> build)
    {
        string nonce = Guid.NewGuid().ToString("N");
        string dir = RefreshDirectory(replica, nonce);
        PrivateDirectory(dir);
        bool installing = false;
        try
        {
            string fresh = Path.Combine(dir, "replica");
            if (!build(fresh)) return false;
            var manifest = new JsonObject();
            foreach (string suffix in ReplicaSidecars)
            {
                // SQLite recreates its process-local shared-memory index when it opens the new WAL.
                if (suffix == "-shm" || !File.Exists(fresh + suffix)) continue;
                if (!OperatingSystem.IsWindows())
                    File.SetUnixFileMode(fresh + suffix, File.Exists(replica + suffix) ? File.GetUnixFileMode(replica + suffix) : UnixFileMode.UserRead | UnixFileMode.UserWrite);
                using var file = new FileStream(fresh + suffix, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
                file.Flush(flushToDisk: true);
                manifest[suffix] = Convert.ToHexStringLower(SHA256.HashData(file));
            }
            SaveProjectFile(Path.Combine(dir, "manifest.json"), JsonSerializer.SerializeToUtf8Bytes(manifest, OutputContext.Default.JsonObject), false);
            // Every client checks this binding under the replica lock. A crash cannot expose a
            // mixture of old and new files as a usable replica before the next .NET open recovers it.
            string expected = Digest(WireJson(new JsonArray("mehscan-upstream/v1", remote, key)));
            string marker = expected + "\nrefresh-v1:" + nonce;
            SaveProjectFile(replica + ".binding", Encoding.UTF8.GetBytes(marker), true);
            installing = true;
            RecoverReplicaRefresh(root, replica, expected, marker);
            installing = false;
            return true;
        }
        finally { if (!installing && Directory.Exists(dir)) Directory.Delete(dir, true); }
    }

    private static (bool Created, bool Upgraded) InitializeUpstream(TursoSession session, string key)
    {
        HashSet<string> Tables() => session.Query([new(UserTableNames)])[0].EnumerateArray().Select(r => (string)TursoSession.Value(r[0])).ToHashSet(StringComparer.Ordinal);
        bool Ready(HashSet<string> names)
        {
            if (names.Count == 0) return false;
            Require(PublicationTables.All(names.Contains), "Upstream publication schema is incomplete or belongs to a different application");
            var metadata = session.Query([new("SELECT repository_key,version FROM upstream_repository WHERE singleton=1")])[0];
            Require(metadata.GetArrayLength() == 1 && Equals(TursoSession.Value(metadata[0][0]), key) && Equals(TursoSession.Value(metadata[0][1]), 1L),
                "Upstream belongs to another repository or uses an unsupported schema");
            return names.Contains("review_resolutions") && names.Contains("publication_lineage");
        }
        var before = Tables();
        if (Ready(before)) return (false, false);
        bool create = before.Count == 0;
        var writes = new List<TursoSession.Statement> { new("CREATE TEMP TABLE mehscan_publication_check(ok INTEGER NOT NULL CHECK(ok=1))"),
            create ? CheckPublication("NOT EXISTS (" + UserTableNames + ")") : CheckPublication("EXISTS(SELECT 1 FROM upstream_repository WHERE singleton=1 AND repository_key=?1 AND version=1)", key) };
        void Schema(string name)
        {
            using var input = typeof(ReviewBundles).Assembly.GetManifestResourceStream("memory-" + name + ".sql")!;
            using var reader = new StreamReader(input);
            foreach (string sql in reader.ReadToEnd().Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)) writes.Add(new(sql));
        }
        if (create) Schema("publication");
        Schema("publication-upgrade");
        if (create) writes.Add(new("INSERT INTO upstream_repository VALUES (1,?1,1)", key));
        writes.Add(new(SyncTable));
        writes.Add(new("DROP TABLE temp.mehscan_publication_check"));
        try { session.Commit(writes); }
        catch (Exception e) when (e is IOException or HttpRequestException or InvalidDataException)
        {
            if (!Ready(Tables())) throw;
            return (create, !create);
        }
        Require(Ready(Tables()), "Upstream did not confirm the publication schema");
        return (create, !create);
    }

    private static SqliteConnection OpenPageReplica(string path)
    {
        var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
        try
        {
            db.Open();
            // Turso rebases from its last remote page boundary. Keep locally generated frames in its WAL.
            const int noCheckpointOnClose = 1006;
            Require(SQLitePCL.raw.sqlite3_db_config(db.Handle!, noCheckpointOnClose, 1, out _) == 0, "Could not preserve replica WAL on close");
            using var cmd = db.CreateCommand();
            Execute(cmd, "PRAGMA trusted_schema=OFF; PRAGMA wal_autocheckpoint=0; PRAGMA foreign_keys=ON");
            return db;
        }
        catch { db.Dispose(); throw; }
    }

    private static JsonObject PreparePageSnapshot(string root, string replica, string fresh, string remote, string key, string revision, JsonObject? prior, out bool initialized)
    {
        string client = Str(prior?["client_unique_id"]) ?? "mehscan-" + Guid.NewGuid();
        using var db = OpenPageReplica(fresh);
        using var cmd = db.CreateCommand();
        Bind(cmd, "PRAGMA quick_check");
        Require(Equals(cmd.ExecuteScalar(), "ok"), "Invalid remote SQLite snapshot");
        var tables = PublicationSchema(cmd, key);
        initialized = tables.Count != 0;
        Execute(cmd, "PRAGMA journal_mode=WAL");
        using var tx = db.BeginTransaction();
        cmd.Transaction = tx;
        Execute(cmd, SyncTable);
        Execute(cmd, """
            CREATE TABLE IF NOT EXISTS turso_cdc (change_id INTEGER PRIMARY KEY AUTOINCREMENT, change_time INTEGER, change_txn_id INTEGER,
                change_type INTEGER, table_name TEXT, id, "before" BLOB, "after" BLOB, updates BLOB);
            CREATE TABLE IF NOT EXISTS turso_cdc_version (table_name TEXT PRIMARY KEY, version TEXT NOT NULL);
            INSERT INTO turso_cdc_version VALUES ('turso_cdc','v2') ON CONFLICT DO NOTHING
            """);
        Bind(cmd, "SELECT version FROM turso_cdc_version WHERE table_name='turso_cdc'");
        Require(Equals(cmd.ExecuteScalar(), "v2"), "Unsupported upstream change capture format");
        Bind(cmd, "SELECT COALESCE(MAX(change_id),0) FROM turso_cdc");
        long acknowledged = (long)cmd.ExecuteScalar()!;
        if (prior != null)
            ReadReplica(root, replica, key, (old, _, _) => RebasePublications(old, cmd, client));
        tx.Commit();
        return new() { ["version"] = "v1", ["client_unique_id"] = client, ["synced_revision"] = new JsonObject { ["type"] = "v1", ["revision"] = revision },
            ["revert_since_wal_salt"] = null, ["revert_since_wal_watermark"] = 0, ["last_pull_unix_time"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["last_push_unix_time"] = Copy(prior?["last_push_unix_time"]), ["last_pushed_pull_gen_hint"] = 0, ["last_pushed_change_id_hint"] = acknowledged,
            ["last_pushed_replay_floor_change_id_hint"] = 0, ["partial_bootstrap_server_revision"] = null, ["fresh_bootstrap_pending_cdc_ack"] = false,
            ["remote_pull_protocol"] = "pages", ["logical_table_names_by_stable_id"] = new JsonObject(),
            ["saved_configuration"] = new JsonObject { ["remote_url"] = remote, ["partial_sync_prefetch"] = null, ["partial_sync_segment_size"] = null } };
    }

    private static bool RebasePublications(SqliteCommand old, SqliteCommand fresh, string client)
    {
        Bind(old, "SELECT COALESCE((SELECT pull_gen FROM turso_sync_last_change_id WHERE client_id=$p0),0)", client);
        long generation = (long)old.ExecuteScalar()!;
        Bind(fresh, "SELECT pull_gen,change_id FROM turso_sync_last_change_id WHERE client_id=$p0", client);
        long ack = 0;
        using (var row = fresh.ExecuteReader())
            if (row.Read())
            {
                Require(row.GetInt64(0) <= generation, "Upstream has a newer replica generation");
                if (row.GetInt64(0) == generation) ack = row.GetInt64(1);
            }
        var log = new PublicationChangeLog(fresh);
        foreach (var change in PendingPublications(old, ack))
        {
            var table = change.Table;
            var args = PublicationValues(old, change);
            if (log.Insert(table.Name, args)) continue;
            Bind(fresh, $"SELECT EXISTS(SELECT 1 FROM {table.Name} WHERE {string.Join(" AND ", table.Columns.Split(',').Select((c,i) => c + " IS $v" + i))})");
            for (int i = 0; i < args.Length; i++) fresh.Parameters.AddWithValue("$v" + i, args[i] ?? DBNull.Value);
            Require((long)fresh.ExecuteScalar()! == 1, "Upstream content conflicts with a staged publication");
        }
        log.Finish();
        Bind(fresh, """
            INSERT INTO turso_sync_last_change_id VALUES ($p0,$gen,0) ON CONFLICT(client_id) DO UPDATE SET pull_gen=excluded.pull_gen,change_id=0
            """, client);
        fresh.Parameters.AddWithValue("$gen", checked(generation + 1));
        fresh.ExecuteNonQuery();
        return true;
    }

    private static string RefreshDirectory(string replica, string nonce) => Path.Combine(Path.GetDirectoryName(replica)!, Path.GetFileName(replica) + ".refresh-" + nonce);

    private static void RecoverReplicaRefresh(string root, string replica, string expected, string marker)
    {
        string prefix = expected + "\nrefresh-v1:";
        Require(marker.StartsWith(prefix, StringComparison.Ordinal) && Guid.TryParseExact(marker[prefix.Length..], "N", out _), "Replica is bound to a different upstream or repository");
        string dir = RefreshDirectory(replica, marker[prefix.Length..]);
        ProjectReceipt.Outside(root, dir);
        Require(ChangedPaths.Kind(dir) == PathKind.Directory, "Missing staged replica refresh");
        string manifestPath = Path.Combine(dir, "manifest.json");
        CheckStore(root, manifestPath);
        var manifest = Read(manifestPath);
        Require(manifest.ValueKind == JsonValueKind.Object && manifest.TryGetProperty("", out _) && manifest.TryGetProperty("-info", out _),
            "Incomplete staged replica replacement");
        var files = new List<(string Source, string Target, bool Present)>();
        foreach (string suffix in ReplicaSidecars)
        {
            string source = Path.Combine(dir, "replica" + suffix), target = replica + suffix;
            CheckStore(root, target);
            CheckStore(root, source);
            bool present = manifest.TryGetProperty(suffix, out var hash);
            if (present)
            {
                // A missing staged file can already have reached its destination before a crash.
                using var input = File.OpenRead(File.Exists(source) ? source : target);
                Require(hash.ValueKind == JsonValueKind.String && Convert.ToHexStringLower(SHA256.HashData(input)) == hash.GetString(),
                    "Incomplete staged replica replacement");
            }
            files.Add((source, target, present));
        }
        foreach (var file in files)
        {
            if (!file.Present) File.Delete(file.Target);
            else if (File.Exists(file.Source)) File.Move(file.Source, file.Target, true);
        }
        SaveProjectFile(replica + ".binding", Encoding.UTF8.GetBytes(expected), true);
        Directory.Delete(dir, true);
    }
}
