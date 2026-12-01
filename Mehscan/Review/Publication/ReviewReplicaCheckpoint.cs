using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static JsonObject CheckpointReplica(string root, string replica, string remote, string key)
    {
        root = BoundRoot(root);
        replica = Path.GetFullPath(replica);
        ValidateRemote(remote);
        Require(!IsLocalFolderKey(key), "Memory sync requires a shared repository key");
        foreach (string suffix in ReplicaSidecars.Append(".lock")) CheckStore(root, replica + suffix);
        using var guard = AcquireStoreLock(replica + ".lock");
        BindReplica(root, replica, remote, key, bootstrap: false);
        var meta = ReadReplica(root, replica, key, (_, info, _) => JsonObject.Create(info)!);
        Require(Str(meta["remote_pull_protocol"]) == "pages" && meta["partial_bootstrap_server_revision"] == null, "Expected a full Turso page replica");
        string wal = replica + "-wal";
        if (File.Exists(wal) && new FileInfo(wal).Length > 32)
            ReplaceReplicaFiles(root, replica, remote, key, fresh =>
            {
                BuildCheckpoint(replica, fresh, meta);
                return true;
            });
        return new() { ["status"] = "checkpointed" };
    }

    private static void BuildCheckpoint(string replica, string fresh, JsonObject meta)
    {
        string wal = replica + "-wal";
        File.Copy(replica, fresh);
        File.Copy(wal, fresh + "-wal");
        long frames = ApplyWal(fresh);
        string baseline = Path.Combine(Path.GetDirectoryName(fresh)!, "baseline");
        var (salt1, salt2) = RestorePageBaseline(replica, baseline, meta, frames);
        WriteRevertWal(baseline, fresh, fresh + "-wal-revert");
        File.WriteAllBytes(fresh + "-wal", []);
        if (File.Exists(replica + "-changes")) File.Copy(replica + "-changes", fresh + "-changes");
        meta["revert_since_wal_salt"] = new JsonArray((long)salt1, (long)salt2);
        meta["revert_since_wal_watermark"] = frames;
        SaveProjectFile(fresh + "-info", JsonSerializer.SerializeToUtf8Bytes(meta, OutputContext.Default.JsonObject), false);
    }

    // Reconstruct the page image at the last server revision from the main file,
    // the synchronized prefix of its WAL, and the revert WAL left by a checkpoint.
    private static (uint Salt1, uint Salt2) RestorePageBaseline(string replica, string baseline, JsonObject meta, long frames = long.MaxValue)
    {
        File.Copy(replica, baseline);
        uint salt1 = 0, salt2 = 0;
        string wal = replica + "-wal";
        if (File.Exists(wal) && new FileInfo(wal).Length >= 32)
        {
            Span<byte> header = stackalloc byte[32];
            using var input = File.OpenRead(wal);
            input.ReadExactly(header);
            salt1 = BinaryPrimitives.ReadUInt32BigEndian(header[16..]);
            salt2 = BinaryPrimitives.ReadUInt32BigEndian(header[20..]);
            var salts = meta["revert_since_wal_salt"] as JsonArray;
            long watermark = salts == null || salts.Count == 2 && (uint)salts[0]! == salt1 && (uint)salts[1]! == salt2 ?
                (long)meta["revert_since_wal_watermark"]! : 0;
            Require(watermark >= 0 && watermark <= Math.Min(frames, (input.Length - 32) / 4120), "Invalid replica checkpoint watermark");
            if (watermark > 0)
            {
                input.Position = 0;
                using (var prefix = File.Create(baseline + "-wal"))
                {
                    long remaining = checked(32 + watermark * 4120);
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
        if (File.Exists(revert) && new FileInfo(revert).Length > 32)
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
        using var db = OpenPageReplica(file);
        using var cmd = db.CreateCommand();
        Bind(cmd, "PRAGMA wal_checkpoint(PASSIVE)");
        long frames;
        using (var row = cmd.ExecuteReader())
        {
            Require(row.Read() && row.GetInt64(0) == 0 && row.GetInt64(1) == row.GetInt64(2), "Incomplete replica checkpoint");
            frames = row.GetInt64(1);
        }
        Execute(cmd, "PRAGMA wal_checkpoint(TRUNCATE)");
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
        Require(before.Length % 4096 == 0 && after.Length % 4096 == 0, "Invalid Turso database page size");
        uint pages = checked((uint)(before.Length / 4096));
        byte[] header = new byte[32], frame = new byte[24], saved = new byte[4096], old = new byte[4096], next = new byte[4096];
        BinaryPrimitives.WriteUInt32BigEndian(header, 0x377f0682); // WAL checksum words in little-endian order.
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(4), 3007000);
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(8), 4096);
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
}
