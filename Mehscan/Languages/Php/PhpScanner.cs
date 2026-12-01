using AstGrep;

namespace Mehscan;

internal static class PhpScanner
{
    private static readonly Lazy<Dictionary<string, RuleDefinition>> Catalog = new(() =>
        RuleCatalog.Definitions(Language.Php, _ => true).Append(PhpDocument.FrameworkEntry).ToDictionary(rule => rule.Id, StringComparer.Ordinal));

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        Dictionary<string, RuleDefinition> rules;
        using (context.Profile?.Measure("rule_compilation")) rules = Catalog.Value;
        var discovered = context.Discovered.Where(file => file.Language == Language.Php).ToArray();
        var selected = files.Select(file => file.Relative).ToHashSet(StringComparer.Ordinal);
        var supporting = discovered.Where(file => !selected.Contains(file.Relative)).ToArray();
        SourceFile[] inputs = [.. files, .. supporting];
        var documents = new PhpDocument?[inputs.Length];
        var parseFailed = new bool[files.Length];

        Parallel.For(0, inputs.Length, context.Workers, index =>
        {
            var file = inputs[index];
            using var analysis = context.Profile?.Measure("analysis");
            try
            {
                byte[] bytes;
                using (context.Profile?.Measure("source_read")) bytes = SourceText.ReadBytes(file, scanInput: true);
                if (index >= files.Length && bytes.AsSpan().IndexOf("<?"u8) < 0) return;
                var source = new SourceText(file.Relative, bytes, context.Profile);
                SyntaxTree tree;
                using (context.Profile?.Measure("parse_context")) tree = new(Language.Php, source.Bytes);
                var document = new PhpDocument(source, tree);
                document.Index();
                documents[index] = document;
                if (index < files.Length) parseFailed[index] = ParseErrors.HasUnsupported(tree);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException) { }
        });
        var parsed = documents.OfType<PhpDocument>().ToArray();
        var project = new PhpProject(parsed);
        foreach (var document in parsed) document.Attach(project);
        using (context.Profile?.Measure("project_symbols"))
        {
            foreach (var document in parsed) document.IndexMiddleware();
            foreach (var document in parsed) document.IndexRouteMounts();
            foreach (var document in parsed) document.IndexRoutes();
        }


        var reports = new FileEvidence<PhpEvidence>[files.Length];
        Parallel.For(0, files.Length, context.Workers, index =>
        {
            var file = files[index];
            if (documents[index] is not {} document)
            {
                reports[index] = new(new(file.Relative, "php", "unreadable", 0), [], []);
                return;
            }
            using var analysis = context.Profile?.Measure("analysis");
            var (evidence, paths) = document.Collect(rules);
            if (context.Changes?.GetValueOrDefault(file.Relative)?.ChangedLines is { Length: > 0 } lines)
            {
                paths.RemoveAll(path => !path.Steps.Any(step => step.Location.Path == file.Relative && Scanner.Overlaps(lines, step.Location)));
                var keep = paths.SelectMany(path => path.Steps).Select(step => step.EvidenceId).ToHashSet(StringComparer.Ordinal);
                evidence.RemoveAll(row => !Scanner.Overlaps(lines, row.Location) && !keep.Contains(row.Id));
            }
            reports[index] = new(new(file.Relative, "php", parseFailed[index] ? "parse_failed" : "scanned", evidence.Count,
                parseFailed[index] ? "parser produced ERROR or missing nodes; retained evidence outside invalid syntax ranges" : null), evidence, paths);
        });
        return new(reports, [.. rules.Keys.Order(StringComparer.Ordinal)]);
    }
}
