using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;
using Microsoft.Win32.SafeHandles;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static partial class LegacyMemory
    {
        [LibraryImport("mehscan_syntax", EntryPoint = "mehscan_same_file")]
        private static partial int SameFile(SafeFileHandle left, SafeFileHandle right);

        internal static JsonObject Run(string store, string origin, string? archive, string? objects, string? assessment)
        {
            try { return RunArchive(store, origin, archive, objects, assessment); }
            catch (InvalidCastException e) { throw new InvalidDataException("Unexpected column type in legacy review history", e); }
        }

        private static JsonObject RunArchive(string store, string origin, string? archive, string? objects, string? assessment)
        {
            Require(!string.IsNullOrWhiteSpace(origin) && !origin.Any(char.IsControl) && Encoding.UTF8.GetByteCount(origin) <= 256, "Invalid legacy origin");
            store = Path.GetFullPath(store);
            CheckFile(store);
            if (archive == null)
            {
                Require(File.Exists(store), "Legacy history requires an existing review memory database");
                using var locked = Lock(store);
                using var db = Open(store, SqliteOpenMode.ReadOnly);
                using var tx = db.BeginTransaction(deferred: true);
                using var cmd = db.CreateCommand();
                cmd.Transaction = tx;
                return History(cmd, origin, assessment);
            }
            archive = ChangedPaths.Resolve(Path.GetFullPath(archive));
            Require(ChangedPaths.Kind(archive) == PathKind.File, "Legacy archive must be a regular file");
            Distinct(archive, store);
            using var source = Open(archive, SqliteOpenMode.ReadOnly);
            using var snapshot = source.BeginTransaction(deferred: true);
            using var read = source.CreateCommand();
            read.Transaction = snapshot;
            read.CommandText = "PRAGMA user_version";
            long version = (long)read.ExecuteScalar()!;
            Require(version is >= 1 and <= 7, "Expected a legacy version 1–7 archive");
            foreach (var row in Query(read, "SELECT root FROM repositories"))
                if (Directory.Exists((string)row[0])) ProjectReceipt.Outside(Path.GetFullPath((string)row[0]), store);
            using var staged = version < 7 ? Open(":memory:", SqliteOpenMode.Memory) : null;
            using var generated = staged?.CreateCommand();
            if (generated != null) Normalize(read, generated, archive, store, objects);

            PrivateDirectory(Path.GetDirectoryName(store)!);
            using var guard = Lock(store);
            Distinct(archive, store);
            using var target = Open(store, SqliteOpenMode.ReadWriteCreate);
            using var write = target.BeginTransaction(deferred: false);
            using var cmdWrite = target.CreateCommand();
            cmdWrite.Transaction = write;
            InstallSchema(cmdWrite);
            if (!Exists(cmdWrite, "legacy_imports"))
            {
                Execute(cmdWrite, "CREATE TABLE legacy_imports(origin TEXT NOT NULL PRIMARY KEY, source_version INTEGER NOT NULL, digest TEXT NOT NULL)");
                foreach (var t in Tables) Execute(cmdWrite, t.ArchiveSchema);
                Execute(cmdWrite, "UPDATE review_memory_schema SET version=3 WHERE version=2");
            }
            Bind(cmdWrite, "SELECT digest FROM legacy_imports WHERE origin=$p0", origin);
            string? previous = cmdWrite.ExecuteScalar() as string;
            if (previous == null) Execute(cmdWrite, "INSERT INTO legacy_imports VALUES ($p0,$p1,'')", origin, version.ToString(System.Globalization.CultureInfo.InvariantCulture));

            using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            digest.AppendData("mehscanLegacyMemory/v1\0"u8);
            if (version < 7) AppendLong(digest, version);
            var counts = new JsonObject();
            void Transfer(Table t)
            {
                SqliteCommand reader = generated != null && Exists(generated, t.Name) ? generated : read;
                AppendBytes(digest, Encoding.UTF8.GetBytes(t.Name));
                long count = 0;
                if (version == 7 || Exists(reader, t.Name))
                {
                    string sql = $"SELECT {string.Join(',', t.Columns)} FROM {t.Name} ORDER BY {t.Key}";
                    using var insert = target.CreateCommand();
                    insert.Transaction = write;
                    if (previous == null)
                    {
                        insert.CommandText = $"INSERT INTO legacy_{t.Name} VALUES ({Parameters(t.Columns.Length + 1)})";
                        insert.Parameters.AddWithValue("$p0", origin);
                        for (int i = 1; i <= t.Columns.Length; i++) insert.Parameters.AddWithValue("$p" + i, DBNull.Value);
                        insert.Prepare();
                    }
                    foreach (var row in Query(reader, sql))
                    {
                        for (int i = 0; i < row.Length; i++)
                        {
                            HashValue(digest, row[i]);
                            if (previous == null) insert.Parameters[i + 1].Value = row[i];
                        }
                        if (previous == null) insert.ExecuteNonQuery();
                        count++;
                    }
                }
                AppendLong(digest, count);
                counts[t.Name] = count;
            }
            foreach (var t in Tables) Transfer(t);
            if (version < 7 && Exists(read, CaseDependencies.Name))
            {
                Execute(cmdWrite, CaseDependencies.ArchiveSchema);
                Transfer(CaseDependencies);
            }
            string identity = Convert.ToHexStringLower(digest.GetHashAndReset());
            Require(previous == null || previous == identity, "Legacy origin already refers to different history");
            if (previous == null) Execute(cmdWrite, "UPDATE legacy_imports SET digest=$p0 WHERE origin=$p1", identity, origin);
            write.Commit();
            return new() { ["authority"] = "historical_context", ["origin"] = origin, ["source_version"] = version, ["digest"] = identity,
                ["reused"] = previous != null, ["counts"] = counts };
        }

        private static void CheckFile(string path) => Require(ChangedPaths.Kind(path) is PathKind.File or PathKind.Missing, $"Expected a regular file at {path}");
        private static SafeFileHandle Lock(string store)
        {
            CheckFile(store + ".lock");
            var handle = AcquireStoreLock(store + ".lock");
            try { CheckFile(store); return handle; }
            catch { handle.Dispose(); throw; }
        }

        private static void Distinct(string source, string destination)
        {
            if (!File.Exists(destination)) return;
            using var a = File.OpenHandle(source, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var b = File.OpenHandle(destination, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Require(SameFile(a, b) == 0, "Legacy archive and destination must be distinct files");
        }

        private static SqliteConnection Open(string path, SqliteOpenMode mode)
        {
            var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = mode, Pooling = false, ForeignKeys = true }.ToString());
            try
            {
                db.Open();
                using var cmd = db.CreateCommand();
                Execute(cmd, "PRAGMA trusted_schema=OFF");
                return db;
            }
            catch { db.Dispose(); throw; }
        }

        private static bool Exists(SqliteCommand cmd, string name)
        {
            Bind(cmd, "SELECT 1 FROM sqlite_schema WHERE type='table' AND name=$p0", name);
            return cmd.ExecuteScalar() != null;
        }

        private static string Parameters(int count) => string.Join(',', Enumerable.Range(0, count).Select(i => "$p" + i));

        private static IEnumerable<object[]> Query(SqliteCommand cmd, string sql, params string?[] values)
        {
            Bind(cmd, sql, values);
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                object[] row = new object[reader.FieldCount];
                reader.GetValues(row);
                yield return row;
            }
        }

        private static void AppendLong(IncrementalHash hash, long n)
        {
            Span<byte> bytes = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(bytes, n);
            hash.AppendData(bytes);
        }
        private static void AppendBytes(IncrementalHash hash, byte[] bytes)
        {
            AppendLong(hash, bytes.LongLength);
            hash.AppendData(bytes);
        }
        private static void HashValue(IncrementalHash hash, object value)
        {
            switch (value)
            {
                case DBNull: hash.AppendData([0]); break;
                case long n: hash.AppendData([1]); AppendLong(hash, n); break;
                case double n: hash.AppendData([2]); AppendLong(hash, BitConverter.DoubleToInt64Bits(n)); break;
                case string s: hash.AppendData([3]); AppendBytes(hash, Encoding.UTF8.GetBytes(s)); break;
                case byte[] b: hash.AppendData([4]); AppendBytes(hash, b); break;
                default: throw new InvalidDataException("Unsupported legacy database value");
            }
        }
    }
}
