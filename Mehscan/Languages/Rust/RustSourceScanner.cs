using AstGrep;

namespace Mehscan;

internal static class RustSourceScanner
{
    internal const string ReviewRevision = "managed-rust-source-v3";

    private sealed record Catalog(PatternSet<RulePattern> Patterns, IReadOnlyDictionary<string, RuleDefinition> Definitions);
    private static readonly Lazy<Catalog> Rules = new(() =>
    {
        var patterns = RuleCatalog.Compile([Language.Rust])[Language.Rust];
        return new(patterns, patterns.Items.Select(p => p.Definition).DistinctBy(r => r.Id).ToDictionary(r => r.Id, StringComparer.Ordinal));
    });

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        var selected = context.IsImpactScan ? files.Select(f => f.Relative).ToHashSet(StringComparer.Ordinal) : null;
        if (selected != null) files = context.Discovered.Where(f => f.Language == Language.Rust).ToArray();
        Catalog catalog;
        using (context.Profile?.Measure("rule_compilation")) catalog = Rules.Value;
        var documents = new RustDocument?[files.Length];
        var reports = new FileEvidence<RustEvidence>[files.Length];
        Parallel.For(0, files.Length, context.Workers, i =>
        {
            var file = files[i];
            using var analysis = context.Profile?.Measure("analysis");
            try
            {
                var source = new SourceText(file, scanInput: true, context.Profile);
                SyntaxTree tree;
                using (context.Profile?.Measure("parse_context")) tree = new(Language.Rust, source.Bytes);
                var document = new RustDocument(file, source, tree, context.IncludeTests);
                document.Index();
                documents[i] = document;
                bool damaged = document.HasParseErrors();
                reports[i] = new(new(file.Relative, "rust", damaged ? "parse_failed" : "scanned", 0,
                    damaged ? "parser produced ERROR or missing nodes; retained evidence outside invalid syntax ranges" : null),
                    document.Evidence, document.Paths);
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                reports[i] = new(new(file.Relative, "rust", "unreadable", 0, e.Message), [], []);
            }
        });
        var parsed = documents.OfType<RustDocument>().ToArray();
        RustProject project;
        using (context.Profile?.Measure("rust_project_context")) project = new(parsed, context.Discovered, context.IncludeReviewQuestions);
        var configurations = new Dictionary<string, SourceConfiguration>(StringComparer.Ordinal);
        foreach (var document in parsed)
        {
            if (project.ReportConfiguration(document) is not {} configuration) continue;
            if (selected == null || selected.Contains(document.Path)) configurations.Add(document.Path, configuration);
        }
        Parallel.For(0, documents.Length, context.Workers, i =>
        {
            if (documents[i] is not {} document || selected != null && !selected.Contains(document.Path) ||
                context.Changes != null && !context.Changes.ContainsKey(document.Path)) return;
            if (document.AvailabilityAt(0).State == "excluded")
            {
                reports[i] = reports[i] with { Coverage = new(document.Path, "rust", "ignored", 0, "Rust module excluded by established source configuration") };
                return;
            }
            using var analysis = context.Profile?.Measure("analysis");
            document.Collect(catalog.Patterns, catalog.Definitions, context.IncludeReviewQuestions);
        });
        if (context.IncludeReviewQuestions)
            foreach (var document in parsed)
                if ((selected == null || selected.Contains(document.Path)) && document.AvailabilityAt(0).State != "excluded" &&
                    (context.Changes == null || context.Changes.ContainsKey(document.Path)))
                    document.CollectCredentialLifecycles(parsed);
        if (context.Changes == null)
        {
            using var link = context.Profile?.Measure("rust_cross_file_inputs");
            project.LinkInputs(parsed.Where(d => (selected == null || selected.Contains(d.Path)) && d.AvailabilityAt(0).State != "excluded").ToArray());
        }
        Parallel.For(0, documents.Length, context.Workers, i =>
        {
            if (documents[i] is not {} document || selected != null && !selected.Contains(document.Path) ||
                context.Changes != null && !context.Changes.ContainsKey(document.Path) || document.AvailabilityAt(0).State == "excluded") return;
            using var analysis = context.Profile?.Measure("analysis");
            document.Finish(context.Changes?.GetValueOrDefault(document.Path)?.ChangedLines);
            reports[i] = reports[i] with { Coverage = reports[i].Coverage with { EvidenceCount = document.Evidence.Count } };
        });
        var rules = catalog.Definitions.Keys.Concat(parsed.SelectMany(d => d.RuleIds)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        return new(selected == null ? reports : reports.Where(r => selected.Contains(r.Coverage.Path)).ToArray(), rules, Configurations: configurations.Count == 0 ? null : configurations);
    }
}
