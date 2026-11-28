using AstGrep;

namespace Mehscan;

internal static class JavaScanner
{
    private static readonly Lazy<PatternSet<RulePattern>> Catalog = new(() =>
        RuleCatalog.Compile([Language.Java], includeSymbols: true)[Language.Java]);

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        var selected = context.IsImpactScan ? files.Select(file => file.Relative).ToHashSet(StringComparer.Ordinal) : null;
        if (selected != null) files = context.Discovered.Where(file => file.Language == Language.Java).ToArray();
        PatternSet<RulePattern> catalog;
        using (context.Profile?.Measure("rule_compilation")) catalog = Catalog.Value;
        var entries = new FileEvidence<JavaEvidence>[files.Length];
        var documents = new JavaDocument?[files.Length];
        Parallel.For(0, files.Length, context.Workers, i =>
        {
            var file = files[i];
            using var time = context.Profile?.Measure("analysis");
            try
            {
                var source = new SourceText(file, scanInput: true, context.Profile);
                SyntaxTree tree;
                using (context.Profile?.Measure("parse_context")) tree = new(Language.Java, source.Bytes);
                var document = new JavaDocument(file.Relative, tree, source);
                documents[i] = document;
                bool damaged = ParseErrors.HasUnsupported(tree);
                entries[i] = new(new(file.Relative, "java", damaged ? "parse_failed" : "scanned", 0,
                    damaged ? "parser produced ERROR or missing nodes; retained evidence outside invalid syntax ranges" : null),
                    document.Evidence, document.Paths);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                entries[i] = new(new(file.Relative, "java", "unreadable", 0, error.Message), [], []);
            }
        });

        JavaProject project;
        using (context.Profile?.Measure("java_project_context")) project = new(documents.OfType<JavaDocument>());
        Parallel.For(0, files.Length, context.Workers, i =>
        {
            if (documents[i] is not {} doc) return;
            using var time = context.Profile?.Measure("analysis");
            doc.Collect(catalog, project);
        });
        using (context.Profile?.Measure("java_project_context")) project.LinkControllerParameters(documents.OfType<JavaDocument>());
        Parallel.For(0, files.Length, context.Workers, i =>
        {
            if (documents[i] is not {} doc || selected != null && !selected.Contains(doc.Path)) return;
            using var time = context.Profile?.Measure("analysis");
            if (context.Changes != null && !context.Changes.TryGetValue(doc.Path, out _)) return;
            doc.Finish(context.Changes?.GetValueOrDefault(doc.Path)?.ChangedLines);
            entries[i] = entries[i] with { Coverage = entries[i].Coverage with { EvidenceCount = doc.Evidence.Count } };
        });
        var rules = catalog.Items.Select(p => p.Definition.Id).Concat(documents.OfType<JavaDocument>().SelectMany(d => d.ObservedRules))
            .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        return new(selected == null ? entries : entries.Where(r => selected.Contains(r.Coverage.Path)).ToArray(), rules);
    }
}
