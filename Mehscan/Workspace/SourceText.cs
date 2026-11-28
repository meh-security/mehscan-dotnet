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
    internal ScanProfile? Profile { get; }
    private readonly List<int> starts = [0];
    private readonly string path;
    private const int BlockSize = 256;
    private readonly int[]? continuationCounts;
    private static readonly SearchValues<byte> Continuations =
        SearchValues.Create(Enumerable.Range(0x80, 64).Select(b => (byte)b).ToArray());

    public SourceText(SourceFile file, bool scanInput = false, ScanProfile? profile = null)
        : this(file.Relative, Read(file, scanInput, profile), profile) { }

    private static byte[] Read(SourceFile file, bool scanInput, ScanProfile? profile)
    {
        using var read = profile?.Measure("source_read");
        return ReadBytes(file, scanInput);
    }

    internal SourceText(string relative, byte[] data, ScanProfile? profile = null)
    {
        path = relative;
        Profile = profile;
        Bytes = data;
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

    internal static byte[] ReadBytes(SourceFile file, bool scanInput = false)
    {
        const int maxTextBytes = 2 * 1024 * 1024;
        if (file.Language == null && new FileInfo(file.FullPath).Length is var length && length > maxTextBytes)
            throw new InvalidDataException(scanInput ? $"secret scan size limit exceeded: {length} bytes is greater than {maxTextBytes}" : $"Text size limit exceeded for {file.Relative}");
        byte[] bytes = File.ReadAllBytes(file.FullPath);
        if (scanInput)
        {
            if (file.Language == null)
            {
                if (bytes.Length > maxTextBytes) throw new InvalidDataException($"secret scan size limit exceeded after read: {bytes.Length} bytes is greater than {maxTextBytes}");
                if (bytes.Contains((byte)0) || LooksBinary(bytes)) throw new InvalidDataException("binary content detected");
            }
            if (!Utf8.IsValid(bytes)) throw new InvalidDataException(file.Language == null ? InvalidTemplateEncoding(bytes) :
                "source could not be read as UTF-8: stream did not contain valid UTF-8");
            return bytes;
        }
        if (bytes.Contains((byte)0) || !Utf8.IsValid(bytes)) throw new InvalidDataException($"Expected UTF-8 text in {file.Relative}");
        if (file.Language == null && (bytes.Length > maxTextBytes || LooksBinary(bytes)))
            throw new InvalidDataException($"Expected bounded text in {file.Relative}");
        return bytes;
    }

    private static string InvalidTemplateEncoding(ReadOnlySpan<byte> bytes)
    {
        int i = 0;
        while (i < bytes.Length)
        {
            var status = Rune.DecodeFromUtf8(bytes[i..], out _, out int count);
            if (status == OperationStatus.NeedMoreData) return $"secret text is not UTF-8: incomplete utf-8 byte sequence from index {i}";
            if (status == OperationStatus.InvalidData) return $"secret text is not UTF-8: invalid utf-8 sequence of {count} bytes from index {i}";
            i += count;
        }
        throw new InvalidOperationException("Expected invalid UTF-8");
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

    internal Location ReviewWindow(int first, int last, Location anchor, out bool truncated)
    {
        int lines = Math.Max(1, starts.Count - (starts.Count > 1 && starts[^1] == Bytes.Length ? 1 : 0));
        int endLine = Math.Min(last, lines);
        if (first < 1 || endLine < first) throw new InvalidDataException($"Review anchor is outside {path}");
        truncated = endLine - first + 1 > 400;
        if (truncated) first = Math.Clamp(anchor.Start.Line - 200, first, endLine - 399);
        endLine = Math.Min(endLine, first + 399);
        int start = starts[first - 1], end = endLine < starts.Count ? starts[endLine] : Bytes.Length;
        if (end - start <= 4096) return Locate(start, end);
        truncated = true;
        int left = Math.Clamp(anchor.Start.ByteOffset, start, end), right = Math.Clamp(anchor.End.ByteOffset, left, end);
        int begin = Math.Clamp(left - Math.Max(0, (4096 - (right - left)) / 2), start, end - 4096);
        int finish = begin + 4096;
        while (begin < finish && (Bytes[begin] & 0xc0) == 0x80) begin++;
        while (finish < Bytes.Length && (Bytes[finish] & 0xc0) == 0x80) finish--;
        return Locate(begin, finish);
    }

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
