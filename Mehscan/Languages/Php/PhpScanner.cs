using AstGrep;

namespace Mehscan;

internal static class PhpScanner
{
    private static readonly Lazy<Dictionary<string, RuleDefinition>> Catalog = new(() =>
        RuleCatalog.Definitions(Language.Php, _ => true).Concat([PhpDocument.FrameworkEntry, PhpDocument.ModelSelector, PhpDocument.ModelFill, PhpDocument.SymfonyWrite])
            .ToDictionary(rule => rule.Id, StringComparer.Ordinal));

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
                if (index >= files.Length && PhpBlade.IsTemplate(file.Relative)) return;
                var source = new SourceText(file.Relative, bytes, context.Profile);
                var (syntax, outputs) = PhpBlade.IsTemplate(file.Relative) ? PhpBlade.Project(bytes) : (bytes, null);
                SyntaxTree tree;
                using (context.Profile?.Measure("parse_context")) tree = new(Language.Php, syntax);
                var document = new PhpDocument(source, tree);
                document.AttachBladeOutput(outputs);
                document.Index();
                documents[index] = document;
                if (index < files.Length) parseFailed[index] = ParseErrors.HasUnsupported(tree);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException) { }
        });
        var parsed = documents.OfType<PhpDocument>().ToArray();
        var project = new PhpProject(parsed, context.Discovered);
        foreach (var document in parsed) document.Attach(project);
        using (context.Profile?.Measure("project_symbols"))
        {
            foreach (var document in documents.Take(files.Length).OfType<PhpDocument>()) document.IndexCodeIncludes();
            foreach (var document in parsed) document.IndexCodeWriters();
            foreach (var document in parsed) document.IndexMiddleware();
            foreach (var document in parsed) document.IndexRouteMounts();
            foreach (var document in parsed) document.IndexRoutes();
            foreach (var document in parsed) document.IndexSymfonyRoutes();
            PhpDocument.IndexHandoffs(parsed);
            if (parsed.Any(document => PhpBlade.IsTemplate(document.Path)))
                foreach (var document in parsed) document.IndexBladeCalls();
        }

        Parallel.For(0, inputs.Length, context.Workers, index =>
        {
            if (documents[index] is {} document && (index < files.Length || document.HasRouteContext))
                document.CollectInputs(rules);
        });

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
            var (evidence, paths) = document.Collect();
            reports[index] = new(new(file.Relative, "php", parseFailed[index] ? "parse_failed" : "scanned", evidence.Count,
                parseFailed[index] ? "parser produced ERROR or missing nodes; retained evidence outside invalid syntax ranges" : null), evidence, paths);
        });
        if (context.Changes != null || supporting.Length != 0) RetainPathEvidence(reports, documents, context.Changes);
        return new(reports, [.. rules.Keys.Order(StringComparer.Ordinal)]);
    }

    private static void RetainPathEvidence(FileEvidence<PhpEvidence>[] reports, PhpDocument?[] documents,
        Dictionary<string, ChangedFile>? changes)
    {
        bool Changed(Location location) => changes?.GetValueOrDefault(location.Path) is {} file &&
            (file.ChangedLines is not { Length: > 0 } lines || Scanner.Overlaps(lines, location));

        var paths = reports.SelectMany(report => report.Paths);
        if (changes != null)
        {
            foreach (var report in reports) report.Paths.RemoveAll(path => !path.Steps.Any(step => Changed(step.Location)));
            var retained = paths.SelectMany(path => path.Steps).Select(step => step.EvidenceId).ToHashSet(StringComparer.Ordinal);
            for (int i = 0; i < reports.Length; i++)
            {
                var report = reports[i];
                report.Evidence.RemoveAll(row => !Changed(row.Location) && !retained.Contains(row.Id));
                reports[i] = report with { Coverage = report.Coverage with { EvidenceCount = report.Evidence.Count } };
            }
        }
        if (documents.Length == reports.Length) return;
        var support = documents.Skip(reports.Length).OfType<PhpDocument>().SelectMany(document => document.InputEvidence)
            .ToDictionary(row => row.Id, StringComparer.Ordinal);
        if (support.Count == 0) return;
        foreach (var report in reports)
        foreach (var path in report.Paths)
            if (support.Remove(path.SourceEvidenceId, out var source)) report.Evidence.Add(source);
    }
}
