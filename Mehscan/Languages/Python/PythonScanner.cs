using AstGrep;

namespace Mehscan;

internal static class PythonScanner
{
    private const string RequestRule = "python-http-request-data";
    private const string RouteRule = "python-http-entrypoint";
    private sealed record Catalog(ILookup<string, (RuleDefinition Rule, RuleSymbol Symbol)> Symbols,
        Dictionary<string, RuleDefinition> Definitions, string[] Rules);
    private static readonly Lazy<Catalog> Rules = new(() =>
    {
        var definitions = RuleCatalog.Definitions(Language.Python, Supports).Concat(PythonDocument.PrimitiveRules)
            .ToDictionary(rule => rule.Id, StringComparer.Ordinal);
        return new(definitions.Values.SelectMany(rule => rule.Symbols.Select(symbol => (Rule: rule, Symbol: symbol)))
            .ToLookup(entry => entry.Symbol.Canonical, StringComparer.Ordinal), definitions,
            definitions.Keys.Order(StringComparer.Ordinal).ToArray());
    });

    private static bool Supports(string id) => PythonDocument.SupportsSql(id) || PythonDocument.SupportsDjangoQuery(id) ||
        PythonDocument.SupportsNoSql(id) || PythonDocument.SupportsUpload(id) ||
        PythonDocument.SupportsBoundary(id) || PythonDocument.SupportsControls(id) || PythonDocument.SupportsPolicyFlags(id) ||
        id is RequestRule or RouteRule or "python-process-execution" or "python-dynamic-code" or
        "python-outbound-http" or "python-pickle-deserialization" or "python-marshal-deserialization" or
        "python-pickle-artifact-deserialization" or "python-numpy-pickle-artifact-deserialization" or
        "python-torch-pickle-artifact-deserialization" or "python-trusted-markup-bypass" or "python-lxml-xpath-query" or
        "python-filesystem-write" or "python-hash-algorithm-selection";

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        Catalog catalog;
        using (context.Profile?.Measure("rule_compilation")) catalog = Rules.Value;
        var discovered = context.Discovered.Where(file => file.Language == Language.Python).ToArray();
        // A repository-owned module can shadow a library. File-list scans also supply this index.
        var localModules = discovered.Where(file => !file.Relative.Contains('/') || System.IO.Path.GetFileNameWithoutExtension(file.Relative) == "__init__")
            .Select(file => file.Relative.Contains('/') ? file.Relative[..file.Relative.IndexOf('/')] : System.IO.Path.GetFileNameWithoutExtension(file.Relative))
            .ToHashSet(StringComparer.Ordinal);
        var reports = new FileEvidence<PythonEvidence>[files.Length];
        var documents = new PythonDocument?[files.Length];
        Parallel.For(0, files.Length, context.Workers, i =>
        {
            var file = files[i];
            using var analysis = context.Profile?.Measure("analysis");
            try
            {
                var source = new SourceText(file, scanInput: true, context.Profile);
                documents[i] = Parse(source, context.Profile, out bool damaged);
                reports[i] = new(new(file.Relative, "python", damaged ? "parse_failed" : "scanned", 0,
                    damaged ? "parser produced ERROR or missing nodes; retained evidence outside invalid syntax ranges" : null), [], []);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                reports[i] = new(new(file.Relative, "python", "unreadable", 0, error.Message), [], []);
            }
        });

        PythonProject project;
        using (context.Profile?.Measure("python_project_context"))
        {
            List<PythonDocument> projectDocuments = [.. documents.OfType<PythonDocument>()];
            if (discovered.Length > files.Length)
            {
                var selected = files.Select(file => file.Relative).ToHashSet(StringComparer.Ordinal);
                var unselected = discovered.Where(file => !selected.Contains(file.Relative)).ToArray();
                var supporting = new PythonDocument?[unselected.Length];
                Parallel.For(0, unselected.Length, context.Workers, i => supporting[i] = ReadProjectSupport(unselected[i], context.Profile));
                projectDocuments.AddRange(supporting.OfType<PythonDocument>());
            }
            project = new([.. projectDocuments], localModules, context.Discovered);
        }

        Parallel.For(0, files.Length, context.Workers, i =>
        {
            if (documents[i] is not {} document) return;
            using var analysis = context.Profile?.Measure("analysis");
            var (evidence, paths) = document.Collect(catalog.Symbols, catalog.Definitions[RequestRule],
                catalog.Definitions[RouteRule], catalog.Definitions, project, context.IncludeReviewQuestions);
            reports[i] = new(reports[i].Coverage with { EvidenceCount = evidence.Count }, evidence, paths);
        });
        using (context.Profile?.Measure("python_project_context"))
        {
            var selected = documents.OfType<PythonDocument>().ToArray();
            PythonDocument.LinkForwardedInputs(project, selected);
            if (context.IncludeReviewQuestions) PythonDocument.LinkMutations(project, documents, reports);
        }
        if (context.Changes is {} changes) FilterChanges(reports, changes);
        return new(reports, catalog.Rules);
    }

    private static void FilterChanges(FileEvidence<PythonEvidence>[] reports, Dictionary<string, ChangedFile> changes)
    {
        bool Included(Location location) => changes.TryGetValue(location.Path, out var changed) &&
            (changed.ChangedLines is not { Length: > 0 } lines || Scanner.Overlaps(lines, location));

        var endpoints = new HashSet<string>(StringComparer.Ordinal);
        foreach (var report in reports)
        {
            report.Paths.RemoveAll(path => !path.Steps.Any(step => Included(step.Location)));
            foreach (var path in report.Paths)
            {
                endpoints.Add(path.SourceEvidenceId);
                endpoints.Add(path.SinkEvidenceId);
                if (path.ProtectionEvidenceIds is {} protections) endpoints.UnionWith(protections);
            }
        }
        for (int i = 0; i < reports.Length; i++)
        {
            var report = reports[i];
            report.Evidence.RemoveAll(row => !Included(row.Location) && !endpoints.Contains(row.Id));
            reports[i] = report with { Coverage = report.Coverage with { EvidenceCount = report.Evidence.Count } };
        }
    }

    private static PythonDocument Parse(SourceText source, ScanProfile? profile, out bool damaged)
    {
        SyntaxTree tree;
        using (profile?.Measure("parse_context")) tree = new(Language.Python, source.Bytes);
        damaged = ParseErrors.HasUnsupported(tree);
        var document = new PythonDocument(source, tree);
        document.Index();
        return document;
    }

    private static PythonDocument? ReadProjectSupport(SourceFile file, ScanProfile? profile)
    {
        try
        {
            var bytes = SourceText.ReadBytes(file, scanInput: true);
            return ProjectSupport(bytes) || System.IO.Path.GetFileName(file.Relative) == "__init__.py"
                ? Parse(new SourceText(file.Relative, bytes, profile), profile, out _) : null;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return null;
        }
    }

    private static bool ProjectSupport(ReadOnlySpan<byte> source) => source.IndexOf("include_router"u8) >= 0 ||
        source.IndexOf("register_blueprint"u8) >= 0 || source.IndexOf("urlpatterns"u8) >= 0 || source.IndexOf("django.urls"u8) >= 0 ||
        source.IndexOf("django.contrib.auth"u8) >= 0 ||
        source.IndexOf("rest_framework"u8) >= 0 || source.IndexOf("django.views"u8) >= 0 || source.IndexOf("connexion"u8) >= 0 ||
        source.IndexOf("django.db"u8) >= 0 || source.IndexOf("class "u8) >= 0 && source.IndexOf("Model"u8) >= 0 ||
        source.IndexOf("contextmanager"u8) >= 0 || source.IndexOf("flask_sqlalchemy"u8) >= 0 ||
        source.IndexOf("APIRouter"u8) >= 0 || source.IndexOf("FastAPI"u8) >= 0 || source.IndexOf("Blueprint"u8) >= 0 || source.IndexOf("Flask"u8) >= 0 ||
        source.IndexOf("getenv"u8) >= 0 || source.IndexOf("environ"u8) >= 0;
}
