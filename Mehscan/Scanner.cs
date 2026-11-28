using AstGrep;

namespace Mehscan;

internal sealed record RuleMatch(string RuleId, Location Location, Dictionary<string, SourceMatch> Captures);
internal sealed record FileMatches<T>(string Path, string Language, string Status, List<T> Matches, string? Detail = null);
internal sealed record MatchReport(string Root, string Analysis, FileMatches<RuleMatch>[] Files, ImpactScope? ImpactScope);

internal static class Scanner
{
    internal readonly record struct Hit(RulePattern Rule, Pattern.Matcher Matcher, int Node, Location Location)
    {
        public Dictionary<string, SourceMatch> Captures(SourceText source)
        {
            var captures = new Dictionary<string, SourceMatch>(StringComparer.Ordinal);
            foreach (var (role, variable) in Rule.Captures)
                if (Matcher.Capture(variable) is {} range)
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
        var files = Scan<RuleMatch>(selected.Where(f => f.Language.HasValue).ToArray(), scope, jobs, false, (file, source, tree, hits, lines, output) =>
        {
            foreach (var hit in hits) output.Add(new(hit.Rule.Definition.Id, hit.Location, hit.Captures(source)));
        }, profile);
        profile?.Count("files", files.Length);
        return new(".", "declarative_pattern_matches", files, scope);
    }

    public static EvidenceReport Evidence(Repository repo, bool includeTests, int jobs, ChangeRequest? request, ScanProfile? profile = null)
    {
        using var timer = profile?.Measure("scan");
        List<SourceFile> files;
        using (profile?.Measure("discovery")) files = repo.Discover(includeTests: includeTests);
        return Evidence(files, includeTests, jobs, request, false, profile);
    }

    internal static EvidenceReport Evidence(List<SourceFile> discovered, bool includeTests, int jobs, ChangeRequest? request, bool deferLocationFilter, ScanProfile? profile = null)
    {
        var (selected, scope) = Select(discovered, includeTests, request);
        profile?.SelectWorkers(jobs, selected);
        var analysisScope = deferLocationFilter && scope?.ResultPolicy == "changed_locations" ? null : scope;
        var native = Scan<CallEvidence>(selected.Where(f => f.Language.HasValue && f.Language is not (Language.Ruby or Language.Csharp)).ToArray(), analysisScope, jobs, true, NativeEvidence.Collect, profile);
        var ruby = RubyScanner.Scan(selected.Where(f => f.Language == Language.Ruby).ToArray(), analysisScope, jobs);
        var csharp = CsharpScanner.Scan(selected.Where(f => f.Language == Language.Csharp).ToArray(), discovered, analysisScope, jobs, profile);
        var templates = TemplateScanner.Scan(selected.Where(f => !f.Language.HasValue).ToArray(), analysisScope, jobs, profile);
        var files = native.Select(f => (
                Coverage: new EvidenceCoverage(f.Path, f.Language, f.Status, f.Matches.Count, f.Detail),
                Evidence: (IEnumerable<EvidenceItem>)f.Matches))
            .Concat(ruby.Select(f => (f.Coverage, Evidence: (IEnumerable<EvidenceItem>)f.Evidence)))
            .Concat(csharp.Select(f => (f.Coverage, Evidence: (IEnumerable<EvidenceItem>)f.Evidence)))
            .Concat(templates.Select(f => (f.Coverage, Evidence: (IEnumerable<EvidenceItem>)f.Evidence)))
            .OrderBy(f => f.Coverage.Path, ChangedSnapshot.PathOrder).ToArray();
        var coverage = files.Select(f => f.Coverage).ToArray();
        profile?.Count("files", coverage.Count(c => c.Status != "unreadable"));
        var evidence = files.SelectMany(f => f.Evidence).ToArray();
        if (ruby.Length == 0 && csharp.Length == 0 && templates.Length == 0)
            return new("mehscan.native-call-evidence/v1", ".", NativeEvidence.RuleIds, coverage, evidence, scope);
        List<string> rules = [.. NativeEvidence.RuleIds];
        if (csharp.Length > 0) rules.AddRange(CsharpScanner.RuleIds);
        if (ruby.Length > 0) rules.AddRange(RubyOperations.RuleIds);
        if (templates.Any(f => f.Coverage.Language == "razor")) rules.AddRange(Razor.RuleIds);
        if (templates.Any(f => f.Coverage.Language == "webforms")) rules.AddRange(WebForms.RuleIds);
        return new("mehscan.source-evidence/v1", ".", [.. rules], coverage, evidence, scope,
            ruby.SelectMany(f => f.Paths).Concat(csharp.SelectMany(f => f.Paths)).Concat(templates.SelectMany(f => f.Paths)).OrderBy(p => p.Id, StringComparer.Ordinal).ToArray());
    }

    private static (SourceFile[], ImpactScope?) Select(List<SourceFile> discovered, bool includeTests, ChangeRequest? request)
    {
        var files = discovered.Where(f => f.Language.HasValue ||
            TemplateScanner.Supports(f.Relative) && (includeTests || !Repository.IsNonproduction(f.Relative))).ToArray();
        var scope = request?.Plan(files);
        if (scope is { FullScan: false })
        {
            var included = (scope.IncludedFiles ?? []).Select(f => f.Path).ToHashSet(StringComparer.Ordinal);
            files = files.Where(f => included.Contains(f.Relative)).ToArray();
        }
        return (files, scope);
    }

    private static FileMatches<T>[] Scan<T>(SourceFile[] files, ImpactScope? scope, int jobs,
        bool nativeEvidence, Action<SourceFile, SourceText, SyntaxTree, IEnumerable<Hit>, ChangedRange[]?, List<T>> collect, ScanProfile? profile = null)
    {
        var changed = scope?.ResultPolicy == "changed_locations"
            ? scope.ChangedFiles.ToDictionary(f => f.Path, StringComparer.Ordinal) : null;
        var languages = files.Select(f => f.Language!.Value).Where(l => !nativeEvidence || l is Language.C or Language.Cpp);
        Dictionary<Language, List<RulePattern>> catalog;
        using (profile?.Measure("rule_compilation")) catalog = RuleCatalog.Compile(languages.ToHashSet(), nativeEvidence ? NativeEvidence.SupportsCatalog : null,
            nativeEvidence ? NativeEvidence.SupportsRule : null);
        var reports = new FileMatches<T>[files.Length];
        Parallel.For(0, files.Length, new ParallelOptions { MaxDegreeOfParallelism = jobs }, i =>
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
                SyntaxTree tree;
                using (profile?.Measure("parse_context")) tree = new SyntaxTree(language, source.Bytes);
                if (ParseErrors.HasUnsupported(tree))
                {
                    reports[i] = new(file.Relative, label, "parse_failed", output);
                    return;
                }
                var change = changed?.GetValueOrDefault(file.Relative);
                var hits = Matches(tree, source, rules, changed == null || change != null, nativeEvidence ? null : change?.ChangedLines);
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
    internal static IEnumerable<Hit> Matches(SyntaxTree tree, SourceText source, List<RulePattern> rules, bool showFile, ChangedRange[]? lines)
    {
        if (!showFile) yield break;
        using var timer = source.Profile?.Measure("declarative_rules");
        var patterns = rules.Where(r => r.Pattern.CanOccurIn(source.Bytes))
            .ToLookup(r => r.Pattern.RootKind ?? ushort.MaxValue, r => (Rule: r, Matcher: r.Pattern.ForTree(tree)));
        if (source.Profile is { } profile)
        {
            int executed = patterns.Sum(group => group.Count());
            profile.Count("declarative_patterns_considered", rules.Count);
            profile.Count("declarative_patterns_executed", executed);
            profile.Count("declarative_patterns_skipped", rules.Count - executed);
        }
        if (patterns.Count == 0) yield break;
        var seen = new HashSet<(string, int, int)>();
        for (int n = 0; n < tree.Count; n++)
        {
            var node = tree[n];
            foreach (var item in patterns[node.Kind])
                if (Match(item.Rule, item.Matcher, n) is {} hit) yield return hit;
            if (node.Kind != ushort.MaxValue)
                foreach (var item in patterns[ushort.MaxValue])
                    if (Match(item.Rule, item.Matcher, n) is {} hit) yield return hit;
        }
        Hit? Match(RulePattern rule, Pattern.Matcher matcher, int n)
        {
            var node = tree[n];
            if (!matcher.Matches(n) || !seen.Add((rule.Definition.Id, node.Start, node.End))) return null;
            var location = source.Locate(node.Start, node.End);
            return lines == null || Overlaps(lines, location) ? new(rule, matcher, n, location) : null;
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
