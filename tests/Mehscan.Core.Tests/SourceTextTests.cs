using System.Text;
using AstGrep;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class SourceTextTests
{
    [Theory]
    [InlineData("aé🌱z", 1, 4, 7)]
    [InlineData("leading\r\né🌱z", 2, 3, 15)]
    public void LocationsUseScalarColumnsAndOriginalByteOffsets(string text, int line, int column, int start)
    {
        var source = new SourceText("notes.ts", Encoding.UTF8.GetBytes(text));
        var match = source.Match(start, start + 1);

        Assert.Equal("z", match.Text);
        Assert.Equal(new Location("notes.ts", new(line, column, start), new(line, column + 1, start + 1)), match.Location);
    }

    [Fact]
    public void PreviewTruncatesAtAUnicodeScalarBoundary()
    {
        string text = string.Concat(Enumerable.Repeat("🌱", 502));
        var source = new SourceText("notes.txt", Encoding.UTF8.GetBytes(text));

        var preview = source.Match(0, source.Bytes.Length);
        Assert.Equal(string.Concat(Enumerable.Repeat("🌱", 500)) + "…", preview.Text);
        Assert.Equal(503, preview.Location.End.Column);
        Assert.Equal(source.Bytes.Length, preview.Location.End.ByteOffset);
    }

    [Fact]
    public void SlicePreservesCrLfAndUsesInclusiveRequestedLines()
    {
        var source = new SourceText("notes.txt", "first\r\nsecond\r\nthird"u8.ToArray());

        var match = source.Slice(2, 2, out bool truncated);
        Assert.Equal("second\r\n", match.Text);
        Assert.Equal(new LineRange(2, 2), match.LineRange);
        Assert.Equal(new Position(2, 1, 7), match.Location.Start);
        Assert.Equal(new Position(3, 1, 15), match.Location.End);
        Assert.False(truncated);
    }

    [Fact]
    public void InvalidUtf8SurfacesAsAnUnreadableSource()
    {
        using var repo = new TestRepository();
        string path = repo.Write("broken.cs", "");
        File.WriteAllBytes(path, [0x66, 0xff]);
        var file = new SourceFile(path, "broken.cs", Language.Csharp);

        Assert.Throws<InvalidDataException>(() => SourceText.ReadBytes(file, scanInput: true));
        Assert.Equal("unreadable", Assert.Single(repo.Evidence().Coverage).Status);
    }
}
