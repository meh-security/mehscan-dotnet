using AstGrep;

namespace Mehscan;

internal sealed record RuleMatch(string RuleId, Location Location, Dictionary<string, SourceMatch> Captures);
internal sealed record FileMatches<T>(string Path, string Language, string Status, List<T> Matches, string? Detail = null);
internal sealed record MatchReport(string Root, string Analysis, FileMatches<RuleMatch>[] Files, ImpactScope? ImpactScope);

internal static class Scanner
{
    internal const string EngineVersion = "0.19.0";

    internal readonly record struct Hit(RulePattern Rule, Pattern.Matcher Matcher, int Node, Location Location,
        (string Variable, int Node)? CaptureOverride)
    {
        private int? OverrideNode(string variable) =>
            CaptureOverride is {} capture && capture.Variable == variable ? capture.Node : null;

        public int? CaptureFirstNode(string variable) => OverrideNode(variable) ?? Matcher.CaptureFirstNode(variable);

        public Dictionary<string, SourceMatch> Captures(SourceText source, SyntaxTree tree)
        {
            var captures = new Dictionary<string, SourceMatch>(StringComparer.Ordinal);
            foreach (var (role, variable) in Rule.Captures)
                if (OverrideNode(variable) is int node)
                    captures.Add(role, source.Match(tree[node].Start, tree[node].End, true));
                else if (Matcher.Capture(variable) is {} range)
                    captures.Add(role, source.Match(range.Start, range.End, true));
            return captures;
        }
    }

    public static MatchReport Run(Repository repo, bool includeTests, int jobs, ChangeRequest? request, ScanProfile? profile = null)
    {
        using var timer = profile?.Measure("scan");
        List<SourceFile> found;
        using (profile?.Measure("discovery")) found = repo.Discover(includeTests: includeTests);
        var (selected, scope) = Select(found, includeTests, request);
        profile?.SelectWorkers(jobs, selected);
        var inputs = selected.Where(f => f.Language.HasValue).ToArray();
        Dictionary<Language, PatternSet<RulePattern>> rules;
        using (profile?.Measure("rule_compilation")) rules = RuleCatalog.Compile(inputs.Select(f => f.Language!.Value).ToHashSet());
        var files = ScanPatterns<RuleMatch>(inputs, new(found, scope, jobs, includeTests, profile), rules, filterHitsByLine: true,
            (file, source, tree, hits, lines, output) =>
            {
                foreach (var hit in hits) output.Add(new(hit.Rule.Definition.Id, hit.Location, hit.Captures(source, tree)));
            });
        profile?.Count("files", files.Length);
        return new(".", "declarative_pattern_matches", files, scope);
    }

    public static EvidenceReport Evidence(Repository repo, bool includeTests, int jobs, ChangeRequest? request, ScanProfile? profile = null, bool deferLocationFilter = false)
    {
        using var timer = profile?.Measure("scan");
        List<SourceFile> files;
        using (profile?.Measure("discovery")) files = repo.Discover(includeTests: includeTests);
        return Evidence(files, includeTests, jobs, request, deferLocationFilter, profile);
    }

    internal static EvidenceReport Evidence(List<SourceFile> discovered, bool includeTests, int jobs, ChangeRequest? request, bool deferLocationFilter,
        ScanProfile? profile = null, bool includeReviewQuestions = false, CsharpSyntaxCache? csharpSyntax = null)
    {
        var (selected, scope) = Select(discovered, includeTests, request);
        profile?.SelectWorkers(jobs, selected);
        var analysisScope = deferLocationFilter && scope?.ResultPolicy == "changed_locations" ? null : scope;
        return LanguageScan.Run(selected, new(discovered, analysisScope, jobs, includeTests, profile, includeReviewQuestions, csharpSyntax), scope);
    }

    private static (SourceFile[], ImpactScope?) Select(List<SourceFile> discovered, bool includeTests, ChangeRequest? request)
    {
        var files = discovered.Where(f => f.Language.HasValue ||
            LanguageScan.SupportsEmbedded(f.Relative) && (includeTests || !Repository.IsNonproduction(f.Relative))).ToArray();
        var scope = request?.Plan(files);
        if (scope is { FullScan: false })
        {
            var included = (scope.IncludedFiles ?? []).Select(f => f.Path).ToHashSet(StringComparer.Ordinal);
            files = files.Where(f => included.Contains(f.Relative)).ToArray();
        }
        return (files, scope);
    }

    internal static FileMatches<T>[] ScanPatterns<T>(SourceFile[] files, ScanContext context, Dictionary<Language, PatternSet<RulePattern>> catalog,
        bool filterHitsByLine, Action<SourceFile, SourceText, SyntaxTree, IEnumerable<Hit>, ChangedRange[]?, List<T>> collect)
    {
        var changed = context.Changes;
        var profile = context.Profile;
        var reports = new FileMatches<T>[files.Length];
        Parallel.For(0, files.Length, context.Workers, i =>
        {
            using var time = profile?.Measure("analysis");
            var file = files[i];
            var language = file.Language!.Value;
            string label = language.ToString().ToLowerInvariant();
            List<T> output = [];
            if (!catalog.TryGetValue(language, out var rules))
            {
                reports[i] = new(file.Relative, label, "no_evidence_pass", output);
                return;
            }
            try
            {
                var source = new SourceText(file, profile: profile);
                if (!context.IncludeTests && language == Language.Javascript &&
                    Repository.JavascriptScanExclusion(file.Relative, source.Bytes) is {} reason)
                {
                    reports[i] = new(file.Relative, label, "ignored", output, reason);
                    return;
                }
                SyntaxTree tree;
                using (profile?.Measure("parse_context")) tree = new SyntaxTree(language, source.Bytes);
                if (ParseErrors.HasUnsupported(tree))
                {
                    reports[i] = new(file.Relative, label, "parse_failed", output);
                    return;
                }
                var change = changed?.GetValueOrDefault(file.Relative);
                var hits = Matches(tree, source, rules, changed == null || change != null, filterHitsByLine ? change?.ChangedLines : null);
                collect(file, source, tree, hits, change?.ChangedLines, output);
                reports[i] = new(file.Relative, label, rules.Count == 0 ? "no_declarative_rules" : "scanned", output);
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                reports[i] = new(file.Relative, label, "unreadable", [], e.Message);
            }
        });
        return reports;
    }

    // A matcher's capture bindings are valid until the iterator advances.
    internal static IEnumerable<Hit> Matches(SyntaxTree tree, SourceText source, PatternSet<RulePattern> rules, bool showFile, ChangedRange[]? lines, Predicate<RulePattern>? include = null)
    {
        if (!showFile) yield break;
        using var timer = source.Profile?.Measure("declarative_rules");
        var search = rules.ForTree(tree, include);
        if (source.Profile is { } profile)
        {
            int executed = search.ActivePatternCount;
            profile.Count("declarative_patterns_considered", search.ConsideredPatternCount);
            profile.Count("declarative_patterns_executed", executed);
            profile.Count("declarative_patterns_skipped", search.ConsideredPatternCount - executed);
        }
        if (search.ActivePatternCount == 0) yield break;
        bool javascript = JavaScriptAnalysis.Supports(tree.Language);
        var seen = new HashSet<(string, int, int)>();
        foreach (var (rule, index, matcher) in search.FindAll())
        {
            (string Variable, int Node)? capture = null;
            if (javascript && !JavaScriptAnalysis.TryResolveParameterCapture(tree, rule, matcher, out capture)) continue;
            var node = tree[index];
            if (!seen.Add((rule.Definition.Id, node.Start, node.End))) continue;
            var location = source.Locate(node.Start, node.End);
            if (lines == null || Overlaps(lines, location)) yield return new(rule, matcher, index, location, capture);
        }
    }

    internal static bool Overlaps(ChangedRange[] ranges, Location location)
    {
        int lo = 0, hi = ranges.Length;
        while (lo < hi)
        {
            int mid = lo + ((hi - lo) / 2);
            if (ranges[mid].End < location.Start.Line) lo = mid + 1;
            else hi = mid;
        }
        return lo < ranges.Length && ranges[lo].Start <= location.End.Line;
    }
}
