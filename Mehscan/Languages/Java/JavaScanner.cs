using AstGrep;

namespace Mehscan;

internal static class JavaScanner
{
    private static PatternSet<RulePattern>? catalog;
    private static readonly Lock CatalogLock = new();

    private static PatternSet<RulePattern> GetCatalog(ScanProfile? profile)
    {
        if (Volatile.Read(ref catalog) is {} cached) return cached;
        lock (CatalogLock)
        {
            if (catalog is {} initialized) return initialized;
            if (profile != null)
                using (profile.Measure("grammar_initialization")) SyntaxTree.InitializeJavaGrammar();
            var compiled = RuleCatalog.Compile([Language.Java], includeSymbols: true, profile: profile)[Language.Java];
            Volatile.Write(ref catalog, compiled);
            return compiled;
        }
    }

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        var selected = context.IsImpactScan ? files.Select(file => file.Relative).ToHashSet(StringComparer.Ordinal) : null;
        if (selected != null) files = context.Discovered.Where(file => file.Language == Language.Java).ToArray();
        PatternSet<RulePattern> catalog;
        using (context.Profile?.Measure("rule_compilation")) catalog = GetCatalog(context.Profile);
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
        using (context.Profile?.Measure("java_project_context"))
        {
            var parsed = documents.OfType<JavaDocument>().ToArray();
            project.LinkControllerParameters(parsed);
            var stored = parsed.SelectMany(doc => doc.CollectStoredWrites()).ToLookup(write => write.Slot);
            if (stored.Count != 0)
            {
                var helpers = parsed.SelectMany(doc => doc.ProcessHelperNames()).ToHashSet(StringComparer.Ordinal);
                foreach (var doc in parsed) doc.CollectStoredReads(stored, helpers);
            }
        }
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
