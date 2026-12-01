using AstGrep;

namespace Mehscan;

internal static class KotlinScanner
{
    internal const string ReviewRevision = "kotlin-callers-mutations-and-channels-v6";
    private static readonly Lazy<PatternSet<RulePattern>> Catalog = new(() =>
        RuleCatalog.Compile([Language.Kotlin], includeSymbols: true)[Language.Kotlin]);

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        var catalog = Catalog.Value;
        var selected = files.Select(file => file.Relative).ToHashSet(StringComparer.Ordinal);
        var inputs = context.Discovered.Where(file => file.Language == Language.Kotlin).ToArray();
        var documents = new KotlinDocument?[inputs.Length];
        var coverage = new EvidenceCoverage?[inputs.Length];
        Parallel.For(0, inputs.Length, context.Workers, i =>
        {
            var file = inputs[i];
            try
            {
                var source = new SourceText(file, scanInput: true, context.Profile);
                var tree = new SyntaxTree(Language.Kotlin, source.Bytes);
                documents[i] = new KotlinDocument(source, tree);
                bool damaged = ParseErrors.HasUnsupported(tree);
                coverage[i] = new(file.Relative, "kotlin", damaged ? "parse_failed" : "scanned", 0,
                    damaged ? "parser produced ERROR or missing nodes; retained evidence outside invalid syntax ranges" : null);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                coverage[i] = new(file.Relative, "kotlin", "unreadable", 0, error.Message);
            }
        });

        var parsed = documents.OfType<KotlinDocument>().ToArray();
        var projectTypes = parsed.SelectMany(d => d.TopLevelTypes).ToHashSet();
        var functions = parsed.SelectMany(d => d.TopLevelFunctions(projectTypes)).GroupBy(f => f.Name, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Select(f => f.Function).ToArray(), StringComparer.Ordinal);
        var beans = parsed.SelectMany(d => d.WebClientBeans()).ToLookup(bean => (bean.Project, bean.Name));
        var java = JavaScanner.ProjectTypes(context);
        var inheritance = parsed.SelectMany(d => d.InheritanceDeclarations()).ToLookup(type => type.Type, StringComparer.Ordinal);
        var repos = parsed.SelectMany(d => d.StoredRepositories()).ToLookup(repository => repository.Type, StringComparer.Ordinal);
        var properties = parsed.SelectMany(d => d.StoredProperties()).ToLookup(property => property.Entity, StringComparer.Ordinal);
        var identities = parsed.SelectMany(d => d.StoredKeys()).ToLookup(key => key.Entity, StringComparer.Ordinal);
        var methodSecurity = parsed.SelectMany(d => d.SpringMethodSecurity()).ToLookup(setting => setting.Project, StringComparer.Ordinal);
        foreach (var doc in parsed)
        {
            doc.SetProject(projectTypes, functions, beans, java, inheritance);
            doc.SetStorageDeclarations(properties, repos);
            doc.StoredIdentities = identities;
            doc.MethodSecurity = methodSecurity;
        }
        var adapters = parsed.SelectMany(d => d.StorageAdapterDeclarations()).ToLookup(adapter => (adapter.Owner, adapter.Method, adapter.Write));
        foreach (var doc in parsed) doc.StorageAdapters = adapters;
        KotlinDocument.BindKtorModules(parsed, context.Discovered);
        Parallel.For(0, inputs.Length, context.Workers, i =>
        {
            if (selected.Contains(inputs[i].Relative)) documents[i]?.CollectEvidence(catalog);
        });
        var writes = repos.Count == 0 || properties.Count == 0 ? Array.Empty<KotlinDocument.StoredWrite>().ToLookup(w => w.Slot)
            : parsed.SelectMany(d => d.StorageWrites()).ToLookup(write => write.Slot);
        var reports = new FileEvidence<KotlinEvidence>[inputs.Length];
        Parallel.For(0, inputs.Length, context.Workers, i =>
        {
            if (!selected.Contains(inputs[i].Relative)) return;
            var row = coverage[i]!;
            if (documents[i] is not {} doc) { reports[i] = new(row, [], []); return; }
            var (evidence, paths) = doc.Finish(writes, context.Changes?.GetValueOrDefault(doc.Path)?.ChangedLines);
            reports[i] = new(row with { EvidenceCount = evidence.Count }, evidence, paths);
        });
        return new(reports.Where((_, i) => selected.Contains(inputs[i].Relative)).ToArray(),
            catalog.Items.Select(item => item.Definition.Id).Concat(KotlinDocument.FilesystemOpenRules)
                .Append(KotlinDocument.SpringSource).Append(KotlinDocument.StoredSource)
                .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray());
    }
}
