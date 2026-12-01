using System.Buffers.Binary;
using System.Text;
using System.Text.Json.Nodes;

namespace Mehscan.Turso.Tests;

public sealed class TursoPageSnapshotTests
{
    [Fact]
    public void IncrementalSnapshotUpdatesOnlySuppliedPagesAndAppendsNewPages()
    {
        using var files = new TestDirectory();
        string path = Path.Combine(files.Root, "replica.db");
        using var reply = Response("r2", 3, replace: false, (1, 21), (2, 30));

        Assert.Equal("r2", TursoSession.ReadPageSnapshot(reply, path, "r1",
            target => File.WriteAllBytes(target, [.. Page(10), .. Page(20)])));
        Assert.Equal<byte>([.. Page(10), .. Page(21), .. Page(30)], File.ReadAllBytes(path));
    }

    [Fact]
    public void IncrementalSnapshotTruncatesPagesBeyondTheServerSize()
    {
        using var files = new TestDirectory();
        string path = Path.Combine(files.Root, "replica.db");
        using var reply = Response("r2", 1, replace: false, (0, 11));

        Assert.Equal("r2", TursoSession.ReadPageSnapshot(reply, path, "r1",
            target => File.WriteAllBytes(target, [.. Page(10), .. Page(20)])));
        Assert.Equal(Page(11), File.ReadAllBytes(path));
    }

    [Fact]
    public void ReplacementUsesCompleteServerImageEvenWhenRevisionIsUnchanged()
    {
        using var files = new TestDirectory();
        string path = Path.Combine(files.Root, "replica.db");
        using var reply = Response("r1", 1, replace: true, (0, 11));

        Assert.Equal("r1", TursoSession.ReadPageSnapshot(reply, path, "r1", _ =>
            throw new InvalidOperationException("Replacement must not use the prior image")));
        Assert.Equal(Page(11), File.ReadAllBytes(path));
    }

    [Fact]
    public void UnchangedRevisionSkipsReconstructingThePreviousImage()
    {
        using var files = new TestDirectory();
        string path = Path.Combine(files.Root, "replica.db");
        using var reply = Response("r1", 1, replace: false);

        Assert.Null(TursoSession.ReadPageSnapshot(reply, path, "r1", _ =>
            throw new InvalidOperationException("An unchanged replica needs no page image")));
        Assert.False(File.Exists(path));
    }

    [Theory]
    [InlineData(1, -1)]
    [InlineData(3, 2)]
    public void IncrementalSnapshotRejectsMissingPages(int size, int page)
    {
        using var files = new TestDirectory();
        string path = Path.Combine(files.Root, "replica.db");
        using var reply = Response("r2", size, replace: false, page < 0 ? [] : [(page, 30)]);

        var error = Assert.Throws<InvalidDataException>(() => TursoSession.ReadPageSnapshot(reply, path, "r1",
            target => File.WriteAllBytes(target, Page(10))));
        Assert.Contains("Incomplete Turso snapshot", error.Message);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    public void SnapshotRejectsDuplicateAndOutOfRangePageIndexes(int invalidIndex)
    {
        using var files = new TestDirectory();
        string path = Path.Combine(files.Root, "replica.db");
        using var reply = Response("r2", 2, replace: false, (0, 10), (invalidIndex, 20));

        var error = Assert.Throws<InvalidDataException>(() => TursoSession.ReadPageSnapshot(reply, path, null, null));
        Assert.Equal("Invalid or duplicate Turso snapshot page", error.Message);
    }

    [Fact]
    public void SnapshotRejectsATruncatedPageFrame()
    {
        using var files = new TestDirectory();
        string path = Path.Combine(files.Root, "replica.db");
        using var reply = Response("r1", 1, replace: false, (0, 11));
        reply.SetLength(reply.Length - 1);

        Assert.Throws<EndOfStreamException>(() => TursoSession.ReadPageSnapshot(reply, path, null, null));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CheckpointPreservesLocalRowsAndCanReconstructTheSynchronizedImage(bool synchronizedRowsInWal)
    {
        using var files = new TestDirectory();
        string replica = Path.Combine(files.Root, "replica.db");
        string checkpoint = Path.Combine(files.Root, "checkpoint.db");
        string restored = Path.Combine(files.Root, "restored.db");
        File.WriteAllBytes(replica, []);
        var metadata = TursoReplica.CreatePageMetadata("http://localhost", "r1", "test-client", 0, null);
        using (var db = TursoReplica.Open(replica))
        using (var cmd = db.CreateCommand())
        {
            cmd.CommandText = """
                PRAGMA page_size=4096;
                PRAGMA journal_mode=WAL;
                CREATE TABLE messages (body TEXT PRIMARY KEY);
                INSERT INTO messages VALUES ('upstream');
                PRAGMA wal_checkpoint(TRUNCATE);
                """;
            cmd.ExecuteNonQuery();
            if (synchronizedRowsInWal)
            {
                cmd.CommandText = "INSERT INTO messages VALUES ('synchronized')";
                cmd.ExecuteNonQuery();
                using var wal = new FileStream(replica + "-wal", FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                Span<byte> header = stackalloc byte[32];
                wal.ReadExactly(header);
                metadata["revert_since_wal_salt"] = new JsonArray(
                    BinaryPrimitives.ReadUInt32BigEndian(header[16..]),
                    BinaryPrimitives.ReadUInt32BigEndian(header[20..]));
                metadata["revert_since_wal_watermark"] = (wal.Length - header.Length) / (24 + TursoReplica.PageSize);
            }
            cmd.CommandText = "INSERT INTO messages VALUES ('local')";
            cmd.ExecuteNonQuery();
        }

        Assert.True(TursoReplica.HasWalFrames(replica));
        TursoReplica.PrepareCheckpoint(replica, checkpoint, metadata);
        Assert.False(TursoReplica.HasWalFrames(checkpoint));
        Assert.True(File.Exists(checkpoint + "-wal-revert"));

        TursoReplica.RestorePageBaseline(checkpoint, restored, metadata);
        string[] baselineRows = synchronizedRowsInWal ? ["synchronized", "upstream"] : ["upstream"];
        string[] localRows = ["local", .. baselineRows];
        Assert.Equal(localRows, ReadMessages(checkpoint));
        Assert.Equal(baselineRows, ReadMessages(restored));
        Assert.Equal(localRows, ReadMessages(replica));

        static string[] ReadMessages(string path)
        {
            using var db = TursoReplica.Open(path);
            using var cmd = db.CreateCommand();
            cmd.CommandText = "SELECT body FROM messages ORDER BY body";
            using var rows = cmd.ExecuteReader();
            List<string> messages = [];
            while (rows.Read()) messages.Add(rows.GetString(0));
            return messages.ToArray();
        }
    }

    private static byte[] Page(byte value)
    {
        var page = new byte[4096];
        page.AsSpan().Fill(value);
        return page;
    }

    private static MemoryStream Response(string revision, int size, bool replace, params (int Index, byte Value)[] pages)
    {
        var response = new MemoryStream();
        using var output = new BinaryWriter(response, Encoding.UTF8, leaveOpen: true);
        Frame(message =>
        {
            message.Write((byte)10);
            message.Write(revision);
            message.Write((byte)16);
            message.Write7BitEncodedInt(size);
            message.Write((byte)26);
            message.Write((byte)0);
            if (replace)
            {
                message.Write((byte)48);
                message.Write((byte)1);
            }
        });
        foreach (var (index, value) in pages)
            Frame(message =>
            {
                if (index != 0)
                {
                    message.Write((byte)8);
                    message.Write7BitEncodedInt(index);
                }
                var page = Page(value);
                message.Write((byte)18);
                message.Write7BitEncodedInt(page.Length);
                message.Write(page);
            });
        response.Position = 0;
        return response;

        void Frame(Action<BinaryWriter> build)
        {
            using var frame = new MemoryStream();
            using var message = new BinaryWriter(frame);
            build(message);
            output.Write7BitEncodedInt(checked((int)frame.Length));
            output.Write(frame.GetBuffer().AsSpan(0, (int)frame.Length));
        }
    }
}
