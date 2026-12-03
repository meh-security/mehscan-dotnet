using AstGrep;

namespace Mehscan;


internal static class CsharpScanner
{
    private const string SourceDirectory = "Mehscan/Languages/Dotnet/";
    private static readonly (string File, string[] Rules)[] RuleOwners =
    [
        ("CsharpIngress", [CsharpDocument.Controller, CsharpDocument.Minimal]),
        ("CsharpRpc", [CsharpDocument.Grpc, CsharpDocument.Hub, CsharpDocument.Wcf]),
        ("CsharpDeserialization", CsharpDocument.SerializerRuleIds),
        ("CsharpOutput", CsharpDocument.OutputRuleIds),
        ("CsharpLegacyWeb", CsharpDocument.LegacyRuleIds),
        ("CsharpFilesystem", CsharpDocument.FilesystemRuleIds),
        ("CsharpStandalone", CsharpDocument.StandaloneRuleIds),
        ("CsharpEfSql", CsharpDocument.EfSqlRuleIds),
        ("CsharpEfPolicy", CsharpDocument.EfPolicyRuleIds),
        ("CsharpStreamingUpload", CsharpDocument.StreamingRuleIds),
        ("CsharpProcess", CsharpDocument.ProcessRuleIds),
        ("CsharpDatabase", CsharpDocument.DatabaseRuleIds),
        ("CsharpArchive", CsharpDocument.ArchiveRuleIds),
        ("CsharpIdentityRules", CsharpDocument.IdentityRuleIds),
        ("CsharpHttpPolicy", CsharpDocument.HttpPolicyRuleIds),
        ("CsharpDirectoryQueries", CsharpDocument.DirectoryRuleIds),
        ("CsharpBusiness", [CsharpDocument.StateTransition]),
        ("CsharpRedirect", CsharpDocument.RedirectRuleIds),
        ("CsharpHttpClients", CsharpDocument.HttpClientRuleIds),
        ("CsharpHandoffs", [CsharpDocument.Forwarded]),
        ("CsharpPrivilege", CsharpDocument.PrivilegeRuleIds),
        ("CsharpCatalogOperations", CsharpDocument.CatalogOperationIds),
        ("CsharpConfiguredCalls", CsharpDocument.ConfiguredCallIds),
        ("CsharpCryptoPolicy", CsharpDocument.CryptoRuleIds),
        ("CsharpMongo", CsharpDocument.MongoRuleIds)
    ];

    internal static readonly IReadOnlyDictionary<string, string> DetectorSources = RuleOwners
        .SelectMany(owner => owner.Rules.Select(rule => (Id: rule, Source: SourceDirectory + owner.File + ".cs")))
        .ToDictionary(rule => rule.Id, rule => rule.Source, StringComparer.Ordinal);

    internal static readonly Lazy<string[]> RuleIds = new(() =>
        [.. RuleOwners.SelectMany(owner => owner.Rules), .. RuleCatalog.CsharpPatternIds().Where(id => !DetectorSources.ContainsKey(id))]);

    internal static string PatternSource(string pass) => SourceDirectory + (pass switch
    {
        nameof(CsharpPatternPass.Directory) => "CsharpDirectoryQueries",
        nameof(CsharpPatternPass.Operations) => "CsharpCatalogOperations",
        nameof(CsharpPatternPass.ProcessArguments) or nameof(CsharpPatternPass.ProcessLaunch) => "CsharpProcess",
        _ => "Csharp" + pass
    }) + ".cs";

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        // Impact scans resolve declarations across the repository and report only included files.
        var selected = context.IsImpactScan ? files.Select(f => f.Relative).ToHashSet(StringComparer.Ordinal) : null;
        if (selected != null) files = context.Discovered.Where(f => f.Language == Language.Csharp).ToArray();
        var results = new FileEvidence<DotnetEvidence>[files.Length];
        DotnetProjects projects;
        using (context.Profile?.Measure("project_symbols")) projects = new(context.Discovered);
        // Index WCF contract interfaces before binding their implementations.
        // Keep ordinary files as UTF-8 snapshots until a worker is ready to analyze their tree.
        var pending = new SourceText?[files.Length];
        var documents = new CsharpDocument?[files.Length];
        var declaresContext = new bool[files.Length];
        var mentionsService = new bool[files.Length];
        var mentionsController = new bool[files.Length];
        var globalImports = new string[]?[files.Length];
        var workers = context.Workers;
        using (context.Profile?.Measure("source_loading_and_secret_scan"))
            Parallel.For(0, files.Length, workers, i =>
            {
                var file = files[i];
                try
                {
                    var source = new SourceText(file, scanInput: true, context.Profile);
                    mentionsService[i] = CsharpDocument.MayReferenceService(source.Bytes);
                    mentionsController[i] = CsharpDocument.MayBindController(source.Bytes);
                    declaresContext[i] = source.Bytes.AsSpan().IndexOf("DbContext"u8) >= 0;
                    if (source.Bytes.AsSpan().IndexOf("global using "u8) >= 0)
                        globalImports[i] = CsharpDocument.ReadGlobalImports(source.Bytes);
                    if (source.Bytes.AsSpan().IndexOf("ServiceContract"u8) >= 0) documents[i] = Parse(i, source);
                    else pending[i] = source;
                }
                catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
                {
                    results[i] = new(new(file.Relative, "csharp", "unreadable", 0, e.Message), [], []);
                }
            });
        var fileImports = new CsharpDocument.ImportScope(globalImports.OfType<string[]>().SelectMany(a => a));
        var contracts = new Dictionary<string, HashSet<string>?>(StringComparer.Ordinal);
        using (context.Profile?.Measure("csharp_rpc_context"))
            foreach (var document in documents) document?.IndexContracts(contracts);
        var changes = context.Changes;
        var models = declaresContext.Contains(true) ? new CsharpDocument.EfModel?[files.Length] : null;
        var handoffs = mentionsService.Contains(true) && mentionsController.Contains(true) ? new CsharpDocument.HandoffFile?[files.Length] : null;
        // Keep compact signatures and source snapshots for the project pass. Reparse only files that actually receive a cross-file parameter.
        var snapshots = handoffs != null ? new SourceText?[files.Length] : null;
        Parallel.For(0, files.Length, workers, i =>
        {
            var document = documents[i];
            if (pending[i] is {} snapshot)
            {
                document = Parse(i, snapshot);
                pending[i] = null;
            }
            if (document == null) return;
            using (context.Profile?.Measure("symbol_rules")) document.CollectHttp();
            if (handoffs != null) handoffs[i] = document.ReadHandoffs(i);
            if (models != null)
                using (context.Profile?.Measure("csharp_model_context")) models[i] = document.ReadEfModel();
            if (selected != null && !selected.Contains(files[i].Relative)) { documents[i] = null; return; }
            if (handoffs?[i] is { Methods.Count: > 0 }) snapshots![i] = document.Snapshot;
            if (models != null && document.HasModelOperations()) documents[i] = document;
            else Complete(i, document, null);
        });
        CsharpDocument.EfModel? projectModel = null;
        if (models != null)
        {
            projectModel = new();
            using (context.Profile?.Measure("csharp_model_context"))
                foreach (var model in models) if (model != null) projectModel.Merge(model);
        }
        var forwarded = handoffs == null ? null : CsharpDocument.ResolveHandoffs(handoffs.OfType<CsharpDocument.HandoffFile>());
        if (models != null || forwarded is { Count: > 0 })
            Parallel.For(0, files.Length, workers, i =>
            {
                var document = documents[i];
                if (forwarded?.Contains(i) == true && snapshots?[i] is {} snapshot)
                {
                    if (document == null)
                    {
                        document = Parse(i, snapshot);
                        if (document == null) return;
                        using (context.Profile?.Measure("symbol_rules")) document.CollectHttp();
                    }
                    document.AddHandoffs(forwarded[i]);
                }
                if (document != null) Complete(i, document, projectModel);
            });
        if (changes != null)
        {
            HashSet<string> retained = new(StringComparer.Ordinal);
            foreach (var result in results)
            {
                result.Paths.RemoveAll(p => !p.Steps.Any(step => context.MatchesChangedScope(step.Location)));
                foreach (var path in result.Paths)
                {
                    retained.Add(path.SourceEvidenceId);
                    retained.Add(path.SinkEvidenceId);
                    if (path.ProtectionEvidenceIds != null) retained.UnionWith(path.ProtectionEvidenceIds);
                    foreach (var step in path.Steps) if (step.EvidenceId != null) retained.Add(step.EvidenceId);
                }
                foreach (var item in result.Evidence.Where(e => context.MatchesChangedScope(e.Location)))
                {
                    retained.Add(item.Id);
                    if (item.RelatedEvidence != null) retained.UnionWith(item.RelatedEvidence);
                }
            }
            for (int i = 0; i < results.Length; i++)
            {
                var result = results[i];
                result.Evidence.RemoveAll(e => !retained.Contains(e.Id));
                results[i] = result with { Coverage = result.Coverage with { EvidenceCount = result.Evidence.Count } };
            }
        }
        return new(selected == null ? results : results.Where(r => r != null && selected.Contains(r.Coverage.Path)).ToArray(), RuleIds.Value);

        void Complete(int i, CsharpDocument document, CsharpDocument.EfModel? model)
        {
            using var time = context.Profile?.Measure("analysis");
            string path = document.File.Relative;
            using (context.Profile?.Measure("symbol_rules"))
            {
                document.CollectRpc(contracts);
                document.CollectCatalogOperations(fileImports);
            }
            using (context.Profile?.Measure("summaries"))
            {
                document.CollectConfiguredCalls();
                document.CollectCryptoPolicy();
                document.CollectSerializers(projects);
                document.CollectHttpPolicy();
                document.CollectStateTransitions();
                document.CollectPrivileges();
                document.CollectIdentity();
                document.CollectArchive();
                document.CollectRedirects();
                document.CollectHttpClients();
                document.CollectWebRequests(fileImports);
                document.CollectOutput();
                document.CollectDirectoryQueries(fileImports);
                document.CollectLegacyWeb();
                document.CollectStreamingUploads();
                document.CollectFilesystem(fileImports);
                if (model is { Contexts.Count: > 0 })
                {
                    document.CollectEfSql(model);
                    document.CollectEfPolicy(model);
                }
                document.CollectDatabase();
                document.CollectMongoQueries();
                document.CollectProcessLaunches(fileImports);
                document.CollectStandalone();
                document.AttachRouteEffects();
                document.FilterInvalidSyntax();
            }
            using (context.Profile?.Measure("security_paths")) document.LinkRequestValues();
            using var sortTime = context.Profile?.Measure("postprocessing");
            document.Evidence.Sort((a, b) =>
            {
                int order = a.Location.Start.ByteOffset.CompareTo(b.Location.Start.ByteOffset);
                if (order == 0) order = string.CompareOrdinal(a.RuleId, b.RuleId);
                return order == 0 ? string.CompareOrdinal(a.Id, b.Id) : order;
            });
            string detail = document.HasSyntaxErrors ? "parser produced ERROR or missing nodes; retained evidence outside invalid syntax ranges" :
                "ASP.NET HTTP and RPC parameter bindings, deserialization, response output, logging, classic ASP.NET, filesystem, standalone C# operations and EF model policies";
            results[i] = new(new(path, "csharp", document.HasSyntaxErrors ? "parse_failed" : "scanned", document.Evidence.Count, detail), document.Evidence, document.Paths);
            documents[i] = null;
        }

        CsharpDocument? Parse(int i, SourceText snapshot)
        {
            using var time = context.Profile?.Measure("analysis");
            using var parseTime = context.Profile?.Measure("parse_context");
            SyntaxTree tree;
            try { tree = context.CsharpSyntax?.Parse(snapshot.Bytes) ?? new SyntaxTree(Language.Csharp, snapshot.Bytes); }
            catch (InvalidDataException e)
            {
                results[i] = new(new(files[i].Relative, "csharp", "unreadable", 0, e.Message), [], []);
                return null;
            }
            var document = new CsharpDocument(files[i], snapshot, tree);
            document.Index();
            return document;
        }
    }
}
