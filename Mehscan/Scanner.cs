using AstGrep;

namespace Mehscan;

internal sealed record RuleMatch(string RuleId, Location Location, Dictionary<string, SourceMatch> Captures);
internal sealed record FileMatches(string Path, string Language, string Status, List<RuleMatch> Matches, string? Detail = null);
internal sealed record MatchReport(string Root, string Analysis, FileMatches[] Files, ImpactScope? ImpactScope);

internal static class Scanner
{
    private static bool Overlaps(ChangedRange[] ranges, Location location)
    {
        // Git emits sorted, non-overlapping hunks. Find the first range ending on or after the match.
        int lo = 0, hi = ranges.Length;
        while (lo < hi)
        {
            int mid = lo + ((hi - lo) / 2);
            if (ranges[mid].End < location.Start.Line) lo = mid + 1;
            else hi = mid;
        }
        return lo < ranges.Length && ranges[lo].Start <= location.End.Line;
    }

    public static MatchReport Run(Repository repo, bool includeTests, int jobs, ChangeRequest? request)
    {
        var files = repo.Discover(includeTests: includeTests).Where(f => f.Language.HasValue).ToArray();
        var scope = request?.Plan(files);
        if (scope is { FullScan: false })
        {
            var included = (scope.IncludedFiles ?? []).Select(f => f.Path).ToHashSet(StringComparer.Ordinal);
            files = files.Where(f => included.Contains(f.Relative)).ToArray();
        }
        var changed = scope?.ResultPolicy == "changed_locations"
            ? scope.ChangedFiles.ToDictionary(f => f.Path, StringComparer.Ordinal) : null;
        var catalog = RuleCatalog.Compile(files.Select(f => f.Language!.Value).ToHashSet());
        var reports = new FileMatches[files.Length];
        Parallel.For(0, files.Length, new ParallelOptions { MaxDegreeOfParallelism = jobs }, i =>
        {
            var file = files[i];
            var language = file.Language!.Value;
            var change = changed?.GetValueOrDefault(file.Relative);
            bool showFile = changed == null || change != null;
            List<RuleMatch> hits = [];
            string label = language.ToString().ToLowerInvariant();
            try
            {
                var source = new SourceText(file);
                var tree = new SyntaxTree(language, source.Bytes);
                if (ParseErrors.HasUnsupported(tree))
                {
                    reports[i] = new(file.Relative, label, "parse_failed", hits);
                    return;
                }
                var byKind = catalog[language].Where(r => r.Pattern.CanOccurIn(source.Bytes))
                    .ToLookup(r => r.Pattern.RootKind ?? ushort.MaxValue, r => (Rule: r, Matcher: r.Pattern.ForTree(tree)));
                var seen = new HashSet<(string, int, int)>();
                for (int n = 0; n < tree.Count; n++)
                {
                    var node = tree[n];
                    Collect(byKind[node.Kind], n);
                    if (node.Kind != ushort.MaxValue) Collect(byKind[ushort.MaxValue], n);
                }

                void Collect(IEnumerable<(RulePattern Rule, Pattern.Matcher Matcher)> patterns, int index)
                {
                    foreach (var (rule, matcher) in patterns)
                    {
                        var node = tree[index];
                        if (!matcher.Matches(index) || !seen.Add((rule.Id, node.Start, node.End))) continue;
                        if (!showFile) continue;
                        var location = source.Locate(node.Start, node.End);
                        if (change?.ChangedLines is {} lines && !Overlaps(lines, location)) continue;
                        var captures = new Dictionary<string, SourceMatch>(StringComparer.Ordinal);
                        foreach (var (role, variable) in rule.Captures)
                            if (matcher.Capture(variable) is {} range)
                                captures.Add(role, source.Match(range.Start, range.End));
                        hits.Add(new(rule.Id, location, captures));
                    }
                }
                reports[i] = new(file.Relative, label, catalog[language].Count == 0 ? "no_declarative_rules" : "scanned", hits);
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                reports[i] = new(file.Relative, label, "unreadable", hits, e.Message);
            }
        });
        return new(".", "declarative_pattern_matches", reports, scope);
    }
}
