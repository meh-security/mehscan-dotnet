using AstGrep;

namespace Mehscan;

internal static class GoScanner
{
    private sealed record Catalog(PatternSet<RulePattern> Patterns, IReadOnlyDictionary<string, RuleDefinition> Definitions);
    private static readonly Lazy<Catalog> Rules = new(() =>
    {
        var patterns = RuleCatalog.Compile([Language.Go], includeSymbols: true)[Language.Go];
        return new(patterns, patterns.Items.Select(p => p.Definition).DistinctBy(d => d.Id).ToDictionary(d => d.Id, StringComparer.Ordinal));
    });

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        var selected = context.IsImpactScan ? files.Select(f => f.Relative).ToHashSet(StringComparer.Ordinal) : null;
        if (selected != null) files = context.Discovered.Where(f => f.Language == Language.Go).ToArray();
        Catalog catalog;
        using (context.Profile?.Measure("rule_compilation")) catalog = Rules.Value;
        var documents = new GoDocument?[files.Length];
        var reports = new FileEvidence<GoEvidence>[files.Length];
        Parallel.For(0, files.Length, context.Workers, i =>
        {
            var file = files[i];
            using var time = context.Profile?.Measure("analysis");
            try
            {
                var source = new SourceText(file, scanInput: true, context.Profile);
                SyntaxTree tree;
                using (context.Profile?.Measure("parse_context")) tree = new(Language.Go, source.Bytes);
                var document = new GoDocument(file.Relative, file.FullPath, source, tree);
                document.Index();
                documents[i] = document;
                bool damaged = ParseErrors.HasUnsupported(tree);
                reports[i] = new(new(file.Relative, "go", damaged ? "parse_failed" : "scanned", 0,
                    damaged ? "parser produced ERROR or missing nodes; retained evidence outside invalid syntax ranges" : null), document.Evidence, document.Paths);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                reports[i] = new(new(file.Relative, "go", "unreadable", 0, e.Message), [], []);
            }
        });
        var parsed = documents.OfType<GoDocument>().ToArray();
        GoProject project;
        using (context.Profile?.Measure("go_project_context")) project = new(parsed);
        Parallel.For(0, documents.Length, context.Workers, i =>
        {
            if (documents[i] is not {} doc) return;
            using var time = context.Profile?.Measure("analysis");
            doc.Collect(catalog.Patterns, catalog.Definitions, project);
        });
        using (context.Profile?.Measure("go_project_context")) project.LinkCalls(parsed, IsReported, context.Changes == null);
        Parallel.For(0, documents.Length, context.Workers, i =>
        {
            if (documents[i] is not {} doc || selected != null && !selected.Contains(doc.Path) ||
                context.Changes != null && !context.Changes.ContainsKey(doc.Path)) return;
            using var time = context.Profile?.Measure("analysis");
            doc.Finish(context.Changes?.GetValueOrDefault(doc.Path)?.ChangedLines);
            reports[i] = reports[i] with { Coverage = reports[i].Coverage with { EvidenceCount = doc.Evidence.Count } };
        });
        var rules = catalog.Definitions.Keys.Concat(parsed.SelectMany(d => d.Rules)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        return new(selected == null ? reports : reports.Where(r => selected.Contains(r.Coverage.Path)).ToArray(), rules);

        bool IsReported(Location location) => (selected == null || selected.Contains(location.Path)) &&
            (context.Changes == null || context.Changes.TryGetValue(location.Path, out var file) &&
                (file.ChangedLines is not { Length: > 0 } lines || Scanner.Overlaps(lines, location)));
    }
}
