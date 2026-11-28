using System.Text;

namespace Mehscan;

internal sealed record ReferencePreview(int Line, string Text, bool Clipped);
internal sealed record ReferenceGroup(string Path, int ReturnedOccurrences, int[] Lines, bool LocationsTruncated, ReferencePreview[] Previews);

internal static class TextQueries
{
    public static Query<List<string>> Paths(Repository repo, string name, int limit)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        CheckLimit(limit);
        var paths = repo.Discover(listLinks: true).Select(f => f.Relative)
            .Where(p => p.Contains(name, StringComparison.OrdinalIgnoreCase)).Take(limit + 1).ToList();
        bool truncated = paths.Count > limit;
        if (truncated) paths.RemoveAt(limit);
        return new(".", "find_source_paths", new("textual", "investigation-source-path-index"), truncated, paths);
    }

    public static Query<List<SourceMatch>> References(Repository repo, string symbol, string? path, string? prefix, int limit)
    {
        ArgumentException.ThrowIfNullOrEmpty(symbol);
        if (path != null && prefix != null) throw new ArgumentException("Choose either --path or --path-prefix");
        CheckLimit(limit);
        var needle = Encoding.UTF8.GetBytes(symbol);
        List<SourceMatch> results = [];
        bool truncated = false;
        foreach (var file in repo.Discover(path, prefix: prefix))
        {
            if (path == null && !Repository.IsReviewText(file)) continue;
            SourceText source;
            try { source = new SourceText(file); }
            catch (Exception e) when (path == null && e is IOException or InvalidDataException or UnauthorizedAccessException) { continue; }
            int start = 0;
            while (start < source.Bytes.Length)
            {
                var rest = source.Bytes.AsSpan(start);
                int newline = rest.IndexOf((byte)'\n');
                int length = newline < 0 ? rest.Length : newline + 1;
                var line = rest[..length];
                int from = 0;
                while (from < length)
                {
                    int found = line[from..].IndexOf(needle);
                    if (found < 0) break;
                    found += from;
                    from = found + needle.Length;
                    if (found > 0 && Rune.DecodeLastFromUtf8(line[..found], out var before, out _) == System.Buffers.OperationStatus.Done && Identifier(before)) continue;
                    if (from < length && Rune.DecodeFromUtf8(line[from..], out var after, out _) == System.Buffers.OperationStatus.Done && Identifier(after)) continue;
                    if (results.Count == limit) { truncated = true; break; }
                    int end = length;
                    while (end > 0 && line[end - 1] is (byte)'\n' or (byte)'\r') end--;
                    results.Add(new(source.Preview(start, start + end), source.Locate(start + found, start + from)));
                }
                if (truncated) break;
                start += length;
            }
            if (truncated) break;
        }
        return new(".", "find_text_references", new("textual", "bounded-identifier-text-search"), truncated, results);
    }

    public static Query<List<ReferenceGroup>> Summarize(Query<List<SourceMatch>> references)
    {
        List<ReferenceGroup> groups = [];
        bool truncated = references.Truncated;
        foreach (var file in references.Results.GroupBy(hit => hit.Location.Path))
        {
            var lines = file.DistinctBy(hit => hit.Location.Start.Line).ToArray();
            bool clipped = lines.Length > 20;
            truncated |= clipped;
            var previews = lines.Take(2).Select(hit =>
            {
                var runes = hit.Text.EnumerateRunes().Take(161).ToArray();
                return new ReferencePreview(hit.Location.Start.Line, string.Concat(runes.Take(160)), runes.Length > 160);
            }).ToArray();
            groups.Add(new(file.Key, file.Count(), lines.Take(20).Select(hit => hit.Location.Start.Line).ToArray(), clipped, previews));
        }
        return new(".", references.Operation, references.Provenance, truncated, groups, Summary: true);
    }

    internal static void CheckLimit(int limit)
    {
        if (limit is < 1 or > 1000) throw new ArgumentException("Query limit must be between 1 and 1000");
    }
    private static bool Identifier(Rune rune) => Rune.IsLetterOrDigit(rune) || rune.Value == '_';
}
