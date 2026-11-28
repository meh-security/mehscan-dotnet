using AstGrep;

namespace Mehscan;

internal static partial class JavaScriptAnalysis
{
    internal static bool Supports(Language? language) => language is Language.Javascript or Language.Typescript or Language.Tsx;

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        // Only impact scans load modules outside the requested output batch.
        var selected = context.IsImpactScan ? files.Select(f => f.Relative).ToHashSet(StringComparer.Ordinal) : null;
        if (selected != null) files = context.Discovered.Where(f => Supports(f.Language) || selected.Contains(f.Relative)).ToArray();
        var languages = files.Select(f => f.Language ?? Language.Javascript).ToHashSet();
        bool hasVue = files.Any(f => VueSfc.Supports(f.Relative));
        if (hasVue) languages.UnionWith([Language.Javascript, Language.Typescript, Language.Tsx]);
        Dictionary<Language, PatternSet<RulePattern>> catalogs;
        using (context.Profile?.Measure("rule_compilation"))
            catalogs = RuleCatalog.Compile(languages, acceptRule: SupportsRule, includeSymbols: true);
        var ruleIds = catalogs.Values.SelectMany(set => set.Items.Select(r => r.Definition.Id))
            .Concat(catalogs.Keys.SelectMany(ProceduralRules)).Distinct().Order(StringComparer.Ordinal).ToArray();
        if (hasVue) ruleIds = [.. ruleIds, "vue-sfc-static-html-control", "vue-sfc-v-html-output"];
        var changes = context.Changes;
        var reports = new FileEvidence<JavaScriptEvidence>[files.Length];
        var documents = new JavaScriptDocument?[files.Length];
        var workers = context.Workers;
        Parallel.For(0, files.Length, workers, i =>
        {
            reports[i] = AnalyzeFile(files[i], catalogs, context, out documents[i]);
        });
        var helpers = documents.OfType<JavaScriptDocument>().SelectMany(d => d.Helpers()).ToArray();
        var exports = helpers.Where(h => h.Export.Length > 0).ToLookup(h => (h.Module, h.Export));
        var locals = helpers.ToLookup(h => (h.Module, h.Name));
        var passwordHelpers = documents.OfType<JavaScriptDocument>().SelectMany(d => d.PasswordHelpers()).ToLookup(h => (h.Module, h.Name));
        var callbacks = documents.OfType<JavaScriptDocument>().SelectMany(d => d.BoundaryHelpers()).ToLookup(h => (h.Module, h.Export));
        var transforms = documents.OfType<JavaScriptDocument>().SelectMany(d => d.FixedFormats()).GroupBy(h => (h.Module, h.Export))
            .ToDictionary(g => g.Key, g => g.OrderBy(h => h.Path, StringComparer.Ordinal).Last().Format);
        var models = documents.OfType<JavaScriptDocument>().SelectMany(d => d.ObjectModels()).ToLookup(p => p.Model, p => p.Field, StringComparer.Ordinal);
        string[] sensitiveUserFields = documents.OfType<JavaScriptDocument>().SelectMany(d => d.ObjectModels(disclosure: true))
            .Where(p => p.Model == "User").Select(p => p.Field).Distinct().Order(StringComparer.Ordinal).ToArray();
        bool mongoDriver = documents.OfType<JavaScriptDocument>().Any(d => d.UsesMongoDriver);
        var imports = new JavaScriptImports(context.Discovered);
        var graph = new JavaScriptModuleGraph(imports, documents.OfType<JavaScriptDocument>());
        var diagnostics = graph.Diagnostics();
        var wrappers = documents.OfType<JavaScriptDocument>().SelectMany(d => d.RouteWrappers()).ToHashSet();
        var routes = documents.OfType<JavaScriptDocument>().SelectMany(d => d.RouteRegistrations(imports, wrappers)).ToLookup(r => r.Module);
        var uniqueModules = files.GroupBy(f => Path.ChangeExtension(f.Relative, null)).Where(g => g.Count() == 1).Select(g => g.Key).ToHashSet();
        Parallel.For(0, files.Length, workers, i =>
        {
            var doc = documents[i];
            documents[i] = null;
            string path = files[i].Relative;
            if (doc == null || selected != null && !selected.Contains(path) || changes != null && !changes.ContainsKey(path)) return;
            doc.CollectObjectInput(models, mongoDriver);
            doc.CollectResponseFields(sensitiveUserFields);
            doc.ApplyHelpers(exports, locals, uniqueModules, imports, graph);
            doc.CollectPasswordStorage(passwordHelpers, imports, uniqueModules);
            doc.ApplyRoutes(routes);
            doc.ApplyBoundaries(callbacks, imports, uniqueModules);
            doc.CollectNextPolicy();
            doc.ApplyFixedFormats(transforms, imports);
            doc.Finish();
            if (changes?.GetValueOrDefault(path)?.ChangedLines is { Length: > 0 } lines)
            {
                doc.Paths.RemoveAll(p => !p.Steps.Any(step => Scanner.Overlaps(lines, step.Location)));
                var keep = doc.Paths.SelectMany(p => p.Steps).Select(s => s.EvidenceId).ToHashSet();
                doc.Evidence.RemoveAll(e => !keep.Contains(e.Id) && !Scanner.Overlaps(lines, e.Location));
            }
            reports[i] = reports[i] with { Coverage = reports[i].Coverage with { EvidenceCount = doc.Evidence.Count } };
        });
        return new(selected == null ? reports : reports.Where(r => selected.Contains(r.Coverage.Path)).ToArray(), ruleIds, diagnostics);
    }

    private static FileEvidence<JavaScriptEvidence> AnalyzeFile(SourceFile file, Dictionary<Language, PatternSet<RulePattern>> catalogs,
        ScanContext context, out JavaScriptDocument? document)
    {
        document = null;
        var language = file.Language ?? Language.Javascript;
        string label = language.ToString().ToLowerInvariant();
        try
        {
            using var time = context.Profile?.Measure("analysis");
            var source = new SourceText(file, scanInput: true, context.Profile);
            if (!context.IncludeTests && language == Language.Javascript && !EjsScripts.Supports(file.Relative) && !VueSfc.Supports(file.Relative))
            {
                string? reason = Repository.JavascriptAssetReason(file.Relative, "", [], []);
                if (reason == null && source.Bytes.Length >= 65536)
                {
                    string text = System.Text.Encoding.UTF8.GetString(source.Bytes);
                    reason = Repository.JavascriptAssetReason(file.Relative, text, source.Bytes, text.Split('\n'));
                    if (reason != null) reason = $"generated or bundled frontend source excluded from SAST ({reason}); available by targeted lookup";
                }
                else if (reason != null) reason += "; available by targeted lookup";
                if (reason != null)
                {
                    return new(new(file.Relative, label, "ignored", 0, reason + "; secret scanning disabled"), [], []);
                }
            }
            if (EjsScripts.Supports(file.Relative))
            {
                if (EjsScripts.Extract(source.Bytes) is not {} script)
                {
                    return new(new(file.Relative, label, "ignored", 0, "EJS template contains no executable inline JavaScript"), [], []);
                }
                source = new(file.Relative, script, context.Profile);
            }
            var component = VueSfc.Supports(file.Relative) ? new VueSfc(file.Relative, source) : null;
            if (component != null) { language = component.Language; label = language.ToString().ToLowerInvariant(); }
            SyntaxTree tree;
            using (context.Profile?.Measure("parse_context")) tree = new(language, component?.Script ?? source.Bytes);
            bool failed = ParseErrors.HasUnsupported(tree);
            var doc = new JavaScriptDocument(file.Relative, tree, source);
            doc.Collect(catalogs[language]);
            if (component != null) doc.CollectVue(component);
            document = doc;
            string? detail = failed ? "parser produced ERROR or missing nodes; retained evidence outside invalid syntax ranges" : component switch
            {
                { Gaps.Count: > 0 } => string.Join("; ", component.Gaps),
                not null => "Vue SFC script and raw-HTML directive scan; no full Vue compiler",
                _ => null
            };
            return new(new(file.Relative, label, failed || component?.Gaps.Count > 0 ? "parse_failed" : "scanned", 0, detail), doc.Evidence, doc.Paths);
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return new(new(file.Relative, label, "unreadable", 0, e.Message), [], []);
        }
    }
}
