using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan.Turso;

internal static class TursoReplica
{
    internal const int PageSize = 4096;
    internal const string AcknowledgementTableSql =
        "CREATE TABLE IF NOT EXISTS turso_sync_last_change_id (client_id TEXT PRIMARY KEY, pull_gen INTEGER, change_id INTEGER)";
    // Keep schema changes visible so publication validation can reject them.
    internal const string PendingChangeRowsSql = """
        FROM turso_cdc
        WHERE change_id > $p0 AND change_type != 2
          AND (table_name = 'sqlite_schema'
            OR (table_name NOT GLOB 'sqlite_*' AND table_name NOT GLOB '__turso_internal_*'
              AND table_name NOT IN ('turso_sync_last_change_id','turso_cdc','turso_cdc_version')))
        """;
    private const int WalHeaderSize = 32;
    private const int FrameHeaderSize = 24;
    private const int FrameSize = FrameHeaderSize + PageSize;

    internal static bool HasWalFrames(string replica)
    {
        string wal = replica + "-wal";
        return File.Exists(wal) && new FileInfo(wal).Length > WalHeaderSize;
    }

    internal static SqliteConnection Open(string path)
    {
        var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
        try
        {
            db.Open();
            // Turso rebases from its last remote page boundary. Keep locally generated frames in its WAL.
            const int noCheckpointOnClose = 1006;
            Require(SQLitePCL.raw.sqlite3_db_config(db.Handle!, noCheckpointOnClose, 1, out _) == 0, "Could not preserve replica WAL on close");
            using var cmd = db.CreateCommand();
            cmd.CommandText = "PRAGMA trusted_schema=OFF; PRAGMA wal_autocheckpoint=0; PRAGMA foreign_keys=ON";
            cmd.ExecuteNonQuery();
            return db;
        }
        catch { db.Dispose(); throw; }
    }

    internal static long InitializeChangeLog(SqliteCommand cmd)
    {
        cmd.Parameters.Clear();
        cmd.CommandText = """
            CREATE TABLE IF NOT EXISTS turso_cdc (change_id INTEGER PRIMARY KEY AUTOINCREMENT, change_time INTEGER, change_txn_id INTEGER,
                change_type INTEGER, table_name TEXT, id, "before" BLOB, "after" BLOB, updates BLOB);
            CREATE TABLE IF NOT EXISTS turso_cdc_version (table_name TEXT PRIMARY KEY, version TEXT NOT NULL);
            INSERT INTO turso_cdc_version VALUES ('turso_cdc','v2') ON CONFLICT DO NOTHING
            """;
        cmd.ExecuteNonQuery();
        cmd.CommandText = "SELECT version FROM turso_cdc_version WHERE table_name='turso_cdc'";
        Require(Equals(cmd.ExecuteScalar(), "v2"), "Unsupported upstream change capture format");
        cmd.CommandText = "SELECT COALESCE(MAX(change_id),0) FROM turso_cdc";
        return (long)cmd.ExecuteScalar()!;
    }

    internal static JsonObject CreatePageMetadata(string remote, string revision, string client, long acknowledged, JsonObject? prior)
    {
        return new() { ["version"] = "v1", ["client_unique_id"] = client, ["synced_revision"] = new JsonObject { ["type"] = "v1", ["revision"] = revision },
            ["revert_since_wal_salt"] = null, ["revert_since_wal_watermark"] = 0L, ["last_pull_unix_time"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["last_push_unix_time"] = prior?["last_push_unix_time"]?.DeepClone(), ["last_pushed_pull_gen_hint"] = 0, ["last_pushed_change_id_hint"] = acknowledged,
            ["last_pushed_replay_floor_change_id_hint"] = 0, ["partial_bootstrap_server_revision"] = null, ["fresh_bootstrap_pending_cdc_ack"] = false,
            ["remote_pull_protocol"] = "pages", ["logical_table_names_by_stable_id"] = new JsonObject(),
            ["saved_configuration"] = new JsonObject { ["remote_url"] = remote, ["partial_sync_prefetch"] = null, ["partial_sync_segment_size"] = null } };
    }

    internal static JsonObject WithPushAcknowledgement(JsonElement info, long generation, long floor, long last)
    {
        var metadata = JsonObject.Create(info)!;
        metadata["last_pushed_pull_gen_hint"] = generation;
        metadata["last_pushed_replay_floor_change_id_hint"] = floor;
        metadata["last_pushed_change_id_hint"] = last;
        metadata["last_push_unix_time"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return metadata;
    }

    internal static long? Timestamp(JsonElement info, string field)
    {
        if (!info.TryGetProperty(field, out var n) || n.ValueKind == JsonValueKind.Null) return null;
        if (n.ValueKind != JsonValueKind.Number || !n.TryGetInt64(out long value)) throw new InvalidDataException($"Invalid replica timestamp {field}");
        return value;
    }

    internal static string? Revision(JsonElement info)
    {
        if (!info.TryGetProperty("synced_revision", out var revision) || revision.ValueKind == JsonValueKind.Null) return null;
        string type = Text(revision, "type");
        if (type == "v1") return Text(revision, "revision");
        Require(type == "legacy", "Unsupported replica revision");
        var frame = Field(revision, "synced_frame_no");
        return $"generation={Field(revision, "generation")},synced_frame_no={(frame.ValueKind == JsonValueKind.Null ? "None" : $"Some({frame})")}";
    }

    internal static long PendingChanges(SqliteCommand cmd, JsonElement info)
    {
        var hint = Field(info, "last_pushed_change_id_hint");
        if (hint.ValueKind != JsonValueKind.Number || !hint.TryGetInt64(out long pushed)) throw new InvalidDataException("Invalid replica change watermark");
        cmd.Parameters.Clear();
        cmd.CommandText = "SELECT COUNT(*) " + PendingChangeRowsSql;
        cmd.Parameters.AddWithValue("$p0", pushed);
        return (long)cmd.ExecuteScalar()!;
    }

    // Read the committed frame count on a private copy. The file can retain old frames after a reset.
    internal static long WalSize(SqliteCommand privateCopy)
    {
        privateCopy.Parameters.Clear();
        privateCopy.CommandText = "PRAGMA wal_checkpoint(PASSIVE)";
        using var checkpoint = privateCopy.ExecuteReader();
        Require(checkpoint.Read(), "Missing replica WAL state");
        long frames = checkpoint.GetInt64(1);
        return frames <= 0 ? 0 : FrameHeaderSize + FrameSize * frames;
    }

    internal static void PrepareCheckpoint(string replica, string fresh, JsonObject meta)
    {
        string wal = replica + "-wal";
        File.Copy(replica, fresh);
        File.Copy(wal, fresh + "-wal");
        long frames = ApplyWal(fresh);
        string baseline = fresh + ".baseline-" + Guid.NewGuid().ToString("N");
        try
        {
            var (salt1, salt2) = RestorePageBaseline(replica, baseline, meta, frames);
            WriteRevertWal(baseline, fresh, fresh + "-wal-revert");
            meta["revert_since_wal_salt"] = new JsonArray(salt1, salt2);
            meta["revert_since_wal_watermark"] = frames;
        }
        finally
        {
            File.Delete(baseline);
            File.Delete(baseline + "-wal");
            File.Delete(baseline + "-shm");
        }
        File.WriteAllBytes(fresh + "-wal", []);
        if (File.Exists(replica + "-changes")) File.Copy(replica + "-changes", fresh + "-changes");
    }

    internal static void RestorePageBaseline(string replica, string baseline, JsonObject meta) =>
        RestorePageBaseline(replica, baseline, meta, long.MaxValue);

    // Reconstruct the page image at the last server revision from the main file,
    // the synchronized prefix of its WAL, and the revert WAL left by a checkpoint.
    private static (uint Salt1, uint Salt2) RestorePageBaseline(string replica, string baseline, JsonObject meta, long frames)
    {
        File.Copy(replica, baseline);
        uint salt1 = 0, salt2 = 0;
        string wal = replica + "-wal";
        if (File.Exists(wal) && new FileInfo(wal).Length >= WalHeaderSize)
        {
            Span<byte> header = stackalloc byte[WalHeaderSize];
            using var input = File.OpenRead(wal);
            input.ReadExactly(header);
            salt1 = BinaryPrimitives.ReadUInt32BigEndian(header[16..]);
            salt2 = BinaryPrimitives.ReadUInt32BigEndian(header[20..]);
            var salts = meta["revert_since_wal_salt"] as JsonArray;
            long watermark = salts == null || salts.Count == 2 && (uint)salts[0]! == salt1 && (uint)salts[1]! == salt2 ?
                (long)meta["revert_since_wal_watermark"]! : 0;
            Require(watermark >= 0 && watermark <= Math.Min(frames, (input.Length - WalHeaderSize) / FrameSize), "Invalid replica checkpoint watermark");
            if (watermark > 0)
            {
                input.Position = 0;
                using (var prefix = File.Create(baseline + "-wal"))
                {
                    long remaining = checked(WalHeaderSize + watermark * FrameSize);
                    byte[] buffer = new byte[64 * 1024];
                    while (remaining != 0)
                    {
                        int n = (int)Math.Min(buffer.Length, remaining);
                        input.ReadExactly(buffer.AsSpan(0, n));
                        prefix.Write(buffer, 0, n);
                        remaining -= n;
                    }
                }
                Require(ApplyWal(baseline) == watermark, "Incomplete synchronized WAL prefix");
            }
        }
        string revert = replica + "-wal-revert";
        if (File.Exists(revert) && new FileInfo(revert).Length > WalHeaderSize)
        {
            File.Copy(revert, baseline + "-wal", true);
            Require(ApplyWal(baseline) > 0, "Invalid replica revert WAL");
        }
        File.Delete(baseline + "-wal");
        File.Delete(baseline + "-shm");
        return (salt1, salt2);
    }

    // Work on copies. SQLite validates frame checksums and determines the actual committed
    // end of the WAL, which can be shorter than the length of a reused WAL file.
    private static long ApplyWal(string file)
    {
        using var db = Open(file);
        using var cmd = db.CreateCommand();
        cmd.CommandText = "PRAGMA wal_checkpoint(PASSIVE)";
        long frames;
        using (var row = cmd.ExecuteReader())
        {
            Require(row.Read() && row.GetInt64(0) == 0 && row.GetInt64(1) == row.GetInt64(2), "Incomplete replica checkpoint");
            frames = row.GetInt64(1);
        }
        cmd.CommandText = "PRAGMA wal_checkpoint(TRUNCATE)";
        cmd.ExecuteNonQuery();
        return frames;
    }

    // The SDK reads this WAL over the checkpointed database to recover the last remote
    // page image before a later pull. Pages allocated by local writes do not belong in it.
    private static void WriteRevertWal(string baseline, string current, string output)
    {
        using var before = File.OpenRead(baseline);
        using var after = File.OpenRead(current);
        using var wal = File.Create(output);
        if (before.Length == 0) return;
        Require(before.Length % PageSize == 0 && after.Length % PageSize == 0, "Invalid Turso database page size");
        uint pages = checked((uint)(before.Length / PageSize));
        byte[] header = new byte[WalHeaderSize], frame = new byte[FrameHeaderSize], saved = new byte[PageSize], old = new byte[PageSize], next = new byte[PageSize];
        BinaryPrimitives.WriteUInt32BigEndian(header, 0x377f0682); // WAL checksum words in little-endian order.
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(4), 3007000);
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(8), PageSize);
        RandomNumberGenerator.Fill(header.AsSpan(16, 8));
        header.AsSpan(16, 8).CopyTo(frame.AsSpan(8));
        uint a = 0, b = 0, pending = 0;
        void Accumulate(ReadOnlySpan<byte> bytes)
        {
            for (int i = 0; i < bytes.Length; i += 8)
            {
                a = unchecked(a + BinaryPrimitives.ReadUInt32LittleEndian(bytes[i..]) + b);
                b = unchecked(b + BinaryPrimitives.ReadUInt32LittleEndian(bytes[(i + 4)..]) + a);
            }
        }
        void Frame(uint size)
        {
            BinaryPrimitives.WriteUInt32BigEndian(frame, pending);
            BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(4), size);
            Accumulate(frame.AsSpan(0, 8));
            Accumulate(saved);
            BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(16), a);
            BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(20), b);
            wal.Write(frame);
            wal.Write(saved);
        }
        for (uint page = 1; page <= pages; page++)
        {
            before.ReadExactly(old);
            if (after.Position < after.Length)
            {
                after.ReadExactly(next);
                if (old.AsSpan().SequenceEqual(next) && (page != 1 || before.Length == after.Length)) continue;
            }
            if (pending == 0)
            {
                Accumulate(header.AsSpan(0, 24));
                BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(24), a);
                BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(28), b);
                wal.Write(header);
            }
            else Frame(0);
            pending = page;
            (saved, old) = (old, saved);
        }
        if (pending != 0) Frame(pages);
        wal.Flush(flushToDisk: true);
    }

    private static void Require(bool condition, string detail)
    {
        if (!condition) throw new InvalidDataException(detail);
    }

    private static JsonElement Field(JsonElement value, string name) =>
        value.ValueKind == JsonValueKind.Object && value.TryGetProperty(name, out var field) ? field :
            throw new InvalidDataException($"Missing Turso replica field '{name}'");

    private static string Text(JsonElement value, string name) => Field(value, name) is { ValueKind: JsonValueKind.String } field ?
        field.GetString()! : throw new InvalidDataException($"Expected a string for Turso replica field '{name}'");
}
