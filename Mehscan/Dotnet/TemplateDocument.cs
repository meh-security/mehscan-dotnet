using System.Text;

namespace Mehscan;

internal sealed record TemplateResult(EvidenceCoverage Coverage, List<DotnetEvidence> Evidence, List<DirectPath> Paths);

internal sealed class TemplateDocument
{
    public readonly record struct Slice(int Start, int End);
    private static readonly DotnetContext Unknown = new(false, new("unknown"), new("unknown"));
    private readonly List<int> lineStarts = [0];
    private readonly int[]? blockBytes;
    private const int Block = 256;
    public string Text { get; }
    public string Path { get; }
    public string Symbol { get; }
    public List<DotnetEvidence> Evidence { get; } = [];
    public List<DirectPath> Paths { get; } = [];

    public TemplateDocument(SourceFile file, bool webForms, ScanProfile? profile = null)
    {
        Path = file.Relative;
        Symbol = webForms ? "WebForms template" : Path.EndsWith(".razor", StringComparison.Ordinal) ? "Razor component" : "Razor view";
        var source = new SourceText(file, scanInput: true, profile);
        Text = Encoding.UTF8.GetString(source.Bytes);
        for (int i = Text.IndexOf('\n'); i >= 0; i = Text.IndexOf('\n', i + 1)) lineStarts.Add(i + 1);
        if (source.Bytes.Length == Text.Length) return;
        blockBytes = new int[Text.Length / Block + 1];
        for (int i = 1; i < blockBytes.Length; i++)
        {
            int start = Boundary((i - 1) * Block), end = Boundary(i * Block);
            blockBytes[i] = blockBytes[i - 1] + Encoding.UTF8.GetByteCount(Text.AsSpan(start, end - start));
        }
    }

    private int Boundary(int i) => i < Text.Length && char.IsLowSurrogate(Text[i]) ? i - 1 : i;
    private int ByteOffset(int i)
    {
        if (blockBytes == null) return i;
        int block = i / Block, start = Boundary(block * Block);
        return blockBytes[block] + Encoding.UTF8.GetByteCount(Text.AsSpan(start, i - start));
    }

    private Position Position(int i)
    {
        int line = lineStarts.BinarySearch(i);
        if (line < 0) line = ~line - 1;
        int offset = ByteOffset(i);
        return new(line + 1, offset - ByteOffset(lineStarts[line]) + 1, offset);
    }

    internal static bool AsciiSpace(char c) => c is ' ' or '\t' or '\r' or '\n' or '\f';

    public Slice Trim(int start, int end)
    {
        while (start < end && AsciiSpace(Text[start])) start++;
        while (start < end && AsciiSpace(Text[end - 1])) end--;
        return new(start, end);
    }

    public string Value(Slice range) => Text[range.Start..range.End];

    // Search each marker in source order so comments can also be consumed in one pass.
    public IEnumerable<int> Markers(string marker, string commentStart, string commentEnd, bool ignoreCase = false)
    {
        var comparison = ignoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        int comment = Text.IndexOf(commentStart, StringComparison.Ordinal);
        for (int cursor = 0; cursor < Text.Length;)
        {
            int next = Text.IndexOf(marker, cursor, comparison);
            if (next < 0) yield break;
            if (comment >= 0 && comment <= next)
            {
                int close = Text.IndexOf(commentEnd, comment + commentStart.Length, StringComparison.Ordinal);
                if (close < 0) yield break;
                cursor = close + commentEnd.Length;
                comment = Text.IndexOf(commentStart, cursor, StringComparison.Ordinal);
            }
            else
            {
                yield return next;
                cursor = next + marker.Length;
            }
        }
    }

    public DotnetEvidence Add(Slice range, Slice argument, string rule, string kind, string capability, string role,
        List<string> tags, string engine, string[]? related = null)
    {
        var location = new Location(Path, Position(range.Start), Position(range.End));
        var capture = new SourceMatch(Value(argument), new(Path, Position(argument.Start), Position(argument.End)));
        string id = EvidenceId.For(Path, rule, location.Start.ByteOffset, location.End.ByteOffset);
        string value = capture.Text.Trim().TrimStart('@');
        if (kind == "sink" && tags.Contains("explicit-raw-html") && !(value.StartsWith('"') && value.EndsWith('"')))
            tags.Add("review-origin:decision-critical");
        var item = new DotnetEvidence(id, rule, kind, capability, location, Symbol, new() { [role] = capture },
            ["CWE-79"], [.. tags], "high", new("textual", engine, 1), Unknown, related);
        Evidence.Add(item);
        return item;
    }

    public static bool Literal(string text) => text.EndsWith('"') && (text.StartsWith('"') || text.StartsWith("@\"", StringComparison.Ordinal));
}
