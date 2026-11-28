using System.Buffers;
using System.Text;
using System.Text.Unicode;

namespace Mehscan;

internal sealed record Position(int Line, int Column, int ByteOffset);
internal sealed record Location(string Path, Position Start, Position End);
internal sealed record LineRange(int StartLine, int EndLine, bool Inclusive = true);
internal sealed record SourceMatch(string Text, Location Location, LineRange? LineRange = null);

internal sealed class SourceText
{
    public byte[] Bytes { get; }
    private readonly List<int> starts = [0];
    private readonly string path;
    private const int BlockSize = 256;
    private readonly int[]? continuationCounts;
    private static readonly SearchValues<byte> Continuations =
        SearchValues.Create(Enumerable.Range(0x80, 64).Select(b => (byte)b).ToArray());

    public SourceText(SourceFile file)
    {
        path = file.Relative;
        Bytes = ReadBytes(file);
        ReadOnlySpan<byte> bytes = Bytes;
        for (int from = 0; from < bytes.Length;)
        {
            int next = bytes[from..].IndexOf((byte)'\n');
            if (next < 0) break;
            from += next + 1;
            starts.Add(from);
        }
        if (!Ascii.IsValid(bytes))
        {
            continuationCounts = new int[bytes.Length / BlockSize + 1];
            for (int block = 1; block < continuationCounts.Length; block++)
                continuationCounts[block] = continuationCounts[block - 1] +
                    bytes.Slice((block - 1) * BlockSize, BlockSize).CountAny(Continuations);
        }
    }

    internal static byte[] ReadBytes(SourceFile file)
    {
        const int maxTextBytes = 2 * 1024 * 1024;
        if (file.Language == null && new FileInfo(file.FullPath).Length > maxTextBytes)
            throw new InvalidDataException($"Text size limit exceeded for {file.Relative}");
        byte[] bytes = File.ReadAllBytes(file.FullPath);
        if (bytes.Contains((byte)0) || !Utf8.IsValid(bytes)) throw new InvalidDataException($"Expected UTF-8 text in {file.Relative}");
        if (file.Language == null && (bytes.Length > maxTextBytes || LooksBinary(bytes)))
            throw new InvalidDataException($"Expected bounded text in {file.Relative}");
        return bytes;
    }

    private static bool LooksBinary(ReadOnlySpan<byte> bytes)
    {
        int controls = 0;
        foreach (byte b in bytes)
            if (b < 0x20 && b is not (9 or 10 or 13)) controls++;
        return (long)controls * 100 > bytes.Length;
    }

    private int ScalarOffset(int offset)
    {
        if (continuationCounts == null) return offset;
        int block = offset / BlockSize;
        ReadOnlySpan<byte> tail = Bytes.AsSpan(block * BlockSize, offset % BlockSize);
        return offset - continuationCounts[block] - tail.CountAny(Continuations);
    }

    private Position PositionAt(int offset)
    {
        int index = starts.BinarySearch(offset);
        if (index < 0) index = ~index - 1;
        return new(index + 1, ScalarOffset(offset) - ScalarOffset(starts[index]) + 1, offset);
    }

    public Location Locate(int start, int end) => new(path, PositionAt(start), PositionAt(end));

    public string Preview(int start, int end, bool boundText = true)
    {
        var text = Bytes.AsSpan(start, end - start);
        string value;
        if (boundText && text.Length > 500)
        {
            int chars = 0, i = 0;
            while (i < text.Length && chars < 500)
            {
                Rune.DecodeFromUtf8(text[i..], out _, out int size);
                i += size;
                chars++;
            }
            value = Encoding.UTF8.GetString(text[..i]) + (i < text.Length ? "…" : "");
        }
        else value = Encoding.UTF8.GetString(text);
        return value;
    }

    public SourceMatch Match(int start, int end, bool boundText = true) =>
        new(Preview(start, end, boundText), Locate(start, end));

    public SourceMatch Slice(int first, int last, out bool truncated)
    {
        int lines = starts.Count - (Bytes.Length > 0 && starts[^1] == Bytes.Length ? 1 : 0);
        if (first < 1 || last < first || first > lines) throw new ArgumentException($"Invalid line range for {path} ({lines} lines)");
        int actual = (int)Math.Min(Math.Min((long)first + 399, last), lines);
        truncated = (long)last - first >= 400;
        int start = starts[first - 1], end = actual < starts.Count ? starts[actual] : Bytes.Length;
        if (end - start > 65536)
        {
            end = start + 65536;
            while ((Bytes[end] & 0xc0) == 0x80) end--;
            truncated = true;
        }
        var match = Match(start, end, false);
        if (start == end) return match;
        int lastLine = match.Location.End.Line - (Bytes[end - 1] == (byte)'\n' ? 1 : 0);
        return match with { LineRange = new(first, lastLine) };
    }
}
