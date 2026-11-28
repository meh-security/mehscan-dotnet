using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;
using Microsoft.Win32.SafeHandles;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed record LocalSnapshot(JsonNode Repository, string RepositoryId, string Source, string Inventory, JsonObject Files, string Id, Dictionary<string, byte[]>? Captured);

    internal sealed record RetentionRequest(string Journal, ulong Generation, ulong? Through = null, string? Repository = null);

    internal static JsonObject MemoryOperation(string command, string root, string directory, string? store, string? baseline, string? stream, string? batch,
        RetentionRequest? retention = null)
    {
        root = BoundRoot(root);
        var cache = FindingContract.ReadInventory(Read(Path.Combine(directory, "scan-cache.json")));
        string input = InventoryFingerprint(cache);
        Require(Text(Read(Path.Combine(directory, "inventory.json")), "input_fingerprint") == input, "Inventory summary does not match cache");
        var repository = cache["identity_catalog"]?["repository"] ?? throw new InvalidDataException("Local memory needs a native inventory");
        string key = Str(repository["repository_key"]) ?? throw new InvalidDataException("Local memory requires a repository key");
        ValidateLocalFolder(root, key);
        string folder = StateFolder(repository);
        if (store == null) ProjectReceipt.Outside(root, folder);
        store = Path.GetFullPath(store ?? Path.Combine(folder, "review-memory.turso"));
        CheckStore(root, store);
        if (command == "memory-location")
        {
            PrivateDirectory(folder);
            return new() { ["state_store"] = Path.Combine(folder, "journal"), ["memory_store"] = store };
        }
        Require(Str(cache["schema_version"]) == "38", "Unsupported review inventory version");
        if (cache["scan"]!["impact_scope"] is JsonObject scope) CheckSnapshot(scope, root);
        ValidateSourceQuestions(root, cache);
        var snapshot = CaptureSources(root, cache, input, retainSource: command == "memory-compare" || retention != null);
        if (retention != null)
        {
            Require(retention.Repository == null || retention.Repository == key, "Memory inventory belongs to a different repository");
            ProjectReceipt.Outside(root, Path.GetFullPath(retention.Journal));
            string streamKey = StateStreamKey(key, stream!);
            var admission = Journal(Path.GetFullPath(retention.Journal), streamKey, false, project: state => state.Admission(streamKey, retention.Generation, snapshot), through: retention.Through);
            return SaveSnapshot(root, store, snapshot, null, cmd => RetainDecisions(cmd, snapshot, stream!, admission));
        }
        return stream == null ? SaveSnapshot(root, store, snapshot, baseline) : ReadMemoryContext(root, store, snapshot, stream, batch, command == "memory-export", cache["scan"]?["impact_scope"]?["comparison"]);
    }

    private static LocalSnapshot CaptureSources(string root, JsonObject cache, string input, bool retainSource = false)
    {
        var catalog = cache["identity_catalog"]!;
        var repository = catalog["repository"]!;
        var files = new JsonObject();
        using var structural = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        structural.AppendData("mehscan-review-sources/v1\0"u8);
        Dictionary<string, byte[]>? captured = retainSource ? new(StringComparer.Ordinal) : null;
        string fingerprint = RepositoryFingerprint(new Repository(root).Discover(), structural, files, captured);
        string source = "review-sources-v1-" + Convert.ToHexStringLower(structural.GetHashAndReset());
        Require(fingerprint == Str(cache["source_fingerprint"]) && source == Str(catalog["source_fingerprint"]), "Inventory no longer matches its review sources");
        string rid = Digest(WireJson(repository)), id = Digest(WireJson(new JsonArray((JsonNode)rid, (JsonNode)source, files.DeepClone())));
        return new(repository, rid, source, input, files, id, captured);
    }

    private static JsonObject SaveSnapshot(string root, string store, LocalSnapshot snapshot, string? baseline, Func<SqliteCommand, JsonObject>? retain = null)
    {
        PrivateDirectory(Path.GetDirectoryName(store)!);
        CheckStore(root, store + ".lock");
        try
        {
            using var guard = AcquireStoreLock(store + ".lock");
            CheckStore(root, store);
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = store, Pooling = false, ForeignKeys = true }.ToString());
            db.Open();
            using var tx = db.BeginTransaction(deferred: false);
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            InstallSchema(cmd);
            JsonObject? changes = baseline == null ? null : SnapshotChanges(cmd, snapshot, baseline);
            var repo = snapshot.Repository;
            Execute(cmd, "INSERT INTO repositories VALUES ($p0,$p1,$p2,$p3) ON CONFLICT(id) DO NOTHING", snapshot.RepositoryId,
                Str(repo["repository_key"]), Str(repo["source_repository_key"]), Str(repo["path_prefix"]));
            bool created = Execute(cmd, "INSERT INTO snapshots VALUES ($p0,$p1,$p2) ON CONFLICT(id) DO NOTHING", snapshot.Id, snapshot.RepositoryId, snapshot.Source) != 0;
            if (created)
            {
                Bind(cmd, "INSERT INTO snapshot_inputs VALUES ($p0,$p1,$p2)", snapshot.Id, "", "");
                cmd.Prepare();
                foreach (var (path, hash) in snapshot.Files)
                {
                    cmd.Parameters[1].Value = path;
                    cmd.Parameters[2].Value = Str(hash)!;
                    cmd.ExecuteNonQuery();
                }
            }
            Execute(cmd, "INSERT INTO inventory_bindings VALUES ($p0,$p1) ON CONFLICT DO NOTHING", snapshot.Id, snapshot.Inventory);
            var retained = retain?.Invoke(cmd);
            tx.Commit();
            return retained ?? new JsonObject { ["snapshot"] = snapshot.Id, ["source_fingerprint"] = snapshot.Source, ["inventory_fingerprint"] = snapshot.Inventory,
                ["files"] = snapshot.Files.Count, ["reused"] = !created, ["base"] = baseline, ["changes"] = changes };
        }
        catch (SqliteException e) { throw new InvalidDataException($"Local memory database: {e.Message}", e); }
    }

    private static JsonObject SnapshotChanges(SqliteCommand cmd, LocalSnapshot snapshot, string baseline)
    {
        Bind(cmd, "SELECT id FROM snapshots WHERE id=$p0 AND repository_id=$p1", baseline, snapshot.RepositoryId);
        Require(cmd.ExecuteScalar() is string, "Base snapshot does not exist in this repository scope");
        var previous = new Dictionary<string,string>(StringComparer.Ordinal);
        if (baseline != snapshot.Id)
        {
            Bind(cmd, "SELECT path, sha256 FROM snapshot_inputs WHERE snapshot_id=$p0", baseline);
            using var reader = cmd.ExecuteReader();
            while (reader.Read()) previous.Add(reader.GetString(0), reader.GetString(1));
        }
        var order = ChangedSnapshot.PathOrder;
        return baseline == snapshot.Id ? new() { ["added"] = new JsonArray(), ["modified"] = new JsonArray(), ["removed"] = new JsonArray() } :
            new() { ["added"] = ScanReport.Strings(snapshot.Files.Select(p => p.Key).Where(p => !previous.ContainsKey(p))),
                ["modified"] = ScanReport.Strings(snapshot.Files.Where(p => previous.TryGetValue(p.Key, out var hash) && hash != Str(p.Value)).Select(p => p.Key)),
                ["removed"] = ScanReport.Strings(previous.Keys.Where(p => !snapshot.Files.ContainsKey(p)).Order(order)) };
    }

    private static void Bind(SqliteCommand cmd, string sql, params ReadOnlySpan<string?> values)
    {
        cmd.CommandText = sql;
        cmd.Parameters.Clear();
        for (int i = 0; i < values.Length; i++) cmd.Parameters.AddWithValue("$p" + i, (object?)values[i] ?? DBNull.Value);
    }

    private static int Execute(SqliteCommand cmd, string sql, params ReadOnlySpan<string?> values)
    {
        Bind(cmd, sql, values);
        return cmd.ExecuteNonQuery();
    }

    private static long SchemaVersion(SqliteCommand cmd)
    {
        Bind(cmd, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'");
        var tables = new HashSet<string>();
        using (var reader = cmd.ExecuteReader()) while (reader.Read()) tables.Add(reader.GetString(0));
        long version = 0;
        if (tables.Count > 0)
        {
            Require(tables.Contains("review_memory_schema"), "Unrecognized memory store");
            Bind(cmd, "SELECT version FROM review_memory_schema");
            using var reader = cmd.ExecuteReader();
            if (!reader.Read() || reader.GetValue(0) is not long v || v is < 1 or > 5 || reader.Read()) throw new InvalidDataException("Unsupported local review memory schema");
            version = v;
        }
        return version;
    }

    private static void InstallSchema(SqliteCommand cmd)
    {
        for (long i = SchemaVersion(cmd) + 1; i <= 2; i++)
        {
            InstallMemorySql(cmd, $"v{i}");
        }
    }

    private static void InstallMemorySql(SqliteCommand cmd, string name)
    {
        using var resource = typeof(ReviewBundles).Assembly.GetManifestResourceStream($"memory-{name}.sql")!;
        using var sql = new StreamReader(resource);
        Execute(cmd, sql.ReadToEnd());
    }

    private static void CheckStore(string root, string path)
    {
        ProjectReceipt.Outside(root, path);
        if (ChangedPaths.Kind(path) is not (PathKind.File or PathKind.Missing)) throw new InvalidDataException($"Memory store must be a regular file: {path}");
    }

    private static void PrivateDirectory(string path)
    {
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(path);
        else Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    [LibraryImport("mehscan_syntax", EntryPoint = "mehscan_open_lock", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int OpenUnixLock(string path);

    [LibraryImport("libc", EntryPoint = "flock", SetLastError = true)]
    private static partial int Flock(SafeFileHandle file, int operation);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool LockFileEx(SafeFileHandle file, uint flags, uint reserved, uint low, uint high, NativeOverlapped* offset);

    private sealed class StoreLockBusy() : IOException("project context replica is busy");

    private static unsafe SafeFileHandle AcquireStoreLock(string path, bool nonblocking = false)
    {
        var handle = OperatingSystem.IsWindows() ? File.OpenHandle(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite) :
            new SafeFileHandle(OpenUnixLock(path), ownsHandle: true);
        return LockHandle(handle, path, true, nonblocking);
    }

    private static unsafe SafeFileHandle LockHandle(SafeFileHandle handle, string path, bool exclusive, bool nonblocking = false)
    {
        if (handle.IsInvalid) { handle.Dispose(); throw new IOException($"Could not open lock {path}"); }
        try
        {
            if (OperatingSystem.IsWindows())
            {
                NativeOverlapped offset = default;
                uint flags = (exclusive ? 2u : 0u) | (nonblocking ? 1u : 0u);
                if (!LockFileEx(handle, flags, 0, uint.MaxValue, uint.MaxValue, &offset))
                {
                    if (nonblocking && Marshal.GetLastPInvokeError() == 33) throw new StoreLockBusy();
                    throw new IOException("Could not acquire the file lock");
                }
            }
            else
            {
                // The reference CLI uses flock on Unix. FileStream.Lock uses POSIX record locks.
                while (Flock(handle, (exclusive ? 2 : 1) | (nonblocking ? 4 : 0)) != 0)
                {
                    int errno = Marshal.GetLastPInvokeError();
                    if (nonblocking && errno is 11 or 35) throw new StoreLockBusy();
                    if (errno != 4) throw new IOException("Could not acquire the file lock");
                }
            }
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }
}
