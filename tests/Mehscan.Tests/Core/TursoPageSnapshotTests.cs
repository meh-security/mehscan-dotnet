using System.Text;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class TursoPageSnapshotTests
{
    [Fact]
    public void IncrementalSnapshotUpdatesOnlySuppliedPagesAndAppendsNewPages()
    {
        using var files = new TestRepository();
        string path = Path.Combine(files.Root, "replica.db");
        using var reply = Response("r2", 3, replace: false, (1, 21), (2, 30));

        Assert.Equal("r2", TursoSession.ReadPageSnapshot(reply, path, "r1",
            target => File.WriteAllBytes(target, [.. Page(10), .. Page(20)])));
        Assert.Equal<byte>([.. Page(10), .. Page(21), .. Page(30)], File.ReadAllBytes(path));
    }

    [Fact]
    public void IncrementalSnapshotTruncatesPagesBeyondTheServerSize()
    {
        using var files = new TestRepository();
        string path = Path.Combine(files.Root, "replica.db");
        using var reply = Response("r2", 1, replace: false, (0, 11));

        Assert.Equal("r2", TursoSession.ReadPageSnapshot(reply, path, "r1",
            target => File.WriteAllBytes(target, [.. Page(10), .. Page(20)])));
        Assert.Equal(Page(11), File.ReadAllBytes(path));
    }

    [Fact]
    public void ReplacementUsesCompleteServerImageEvenWhenRevisionIsUnchanged()
    {
        using var files = new TestRepository();
        string path = Path.Combine(files.Root, "replica.db");
        using var reply = Response("r1", 1, replace: true, (0, 11));

        Assert.Equal("r1", TursoSession.ReadPageSnapshot(reply, path, "r1", _ =>
            throw new InvalidOperationException("Replacement must not use the prior image")));
        Assert.Equal(Page(11), File.ReadAllBytes(path));
    }

    [Fact]
    public void UnchangedRevisionSkipsReconstructingThePreviousImage()
    {
        using var files = new TestRepository();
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
        using var files = new TestRepository();
        string path = Path.Combine(files.Root, "replica.db");
        using var reply = Response("r2", size, replace: false, page < 0 ? [] : [(page, 30)]);

        var error = Assert.Throws<InvalidDataException>(() => TursoSession.ReadPageSnapshot(reply, path, "r1",
            target => File.WriteAllBytes(target, Page(10))));
        Assert.Contains("Incomplete Turso snapshot", error.Message);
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
