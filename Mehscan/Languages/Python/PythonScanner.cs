using AstGrep;

namespace Mehscan;

internal static class PythonScanner
{
    private const string RequestRule = "python-http-request-data";
    private sealed record Catalog(ILookup<string, (RuleDefinition Rule, RuleSymbol Symbol)> Symbols, RuleDefinition Request, string[] Rules);
    private static readonly Lazy<Catalog> Rules = new(() =>
    {
        var definitions = RuleCatalog.Compile([Language.Python], acceptRule: Supports, includeSymbols: true)[Language.Python].Items
            .Select(item => item.Definition).DistinctBy(rule => rule.Id).ToArray();
        return new(definitions.SelectMany(rule => rule.Symbols.Select(symbol => (Rule: rule, Symbol: symbol)))
            .ToLookup(entry => entry.Symbol.Canonical, StringComparer.Ordinal), definitions.Single(rule => rule.Id == RequestRule),
            definitions.Select(rule => rule.Id).Order(StringComparer.Ordinal).ToArray());
    });

    private static bool Supports(string id) => id is RequestRule or "python-process-execution" or "python-dynamic-code" or "python-outbound-http" or
        "python-pickle-deserialization" or "python-marshal-deserialization" or "python-pickle-artifact-deserialization" or
        "python-numpy-pickle-artifact-deserialization" or "python-torch-pickle-artifact-deserialization" or
        "python-trusted-markup-bypass" or "python-lxml-xpath-query" or "python-filesystem-write" or "python-hash-algorithm-selection";

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        Catalog catalog;
        using (context.Profile?.Measure("rule_compilation")) catalog = Rules.Value;
        // A repository-owned module can shadow a library. File-list scans also supply this index.
        var localModules = context.Discovered.Where(file => file.Language == Language.Python)
            .Where(file => !file.Relative.Contains('/') || Path.GetFileNameWithoutExtension(file.Relative) == "__init__")
            .Select(file => file.Relative.Contains('/') ? file.Relative[..file.Relative.IndexOf('/')] : Path.GetFileNameWithoutExtension(file.Relative))
            .ToHashSet(StringComparer.Ordinal);
        var reports = new FileEvidence<PythonEvidence>[files.Length];
        Parallel.For(0, files.Length, context.Workers, i =>
        {
            var file = files[i];
            using var analysis = context.Profile?.Measure("analysis");
            try
            {
                var source = new SourceText(file, scanInput: true, context.Profile);
                SyntaxTree tree;
                using (context.Profile?.Measure("parse_context")) tree = new(Language.Python, source.Bytes);
                var change = context.Changes?.GetValueOrDefault(file.Relative);
                var (evidence, paths) = context.Changes == null || change != null
                    ? new PythonDocument(source, tree).Collect(catalog.Symbols, catalog.Request, localModules, change?.ChangedLines) : ([], []);
                bool damaged = ParseErrors.HasUnsupported(tree);
                reports[i] = new(new(file.Relative, "python", damaged ? "parse_failed" : "scanned", evidence.Count,
                    damaged ? "parser produced ERROR or missing nodes; retained evidence outside invalid syntax ranges" : null), evidence, paths);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                reports[i] = new(new(file.Relative, "python", "unreadable", 0, error.Message), [], []);
            }
        });
        return new(reports, catalog.Rules);
    }
}
