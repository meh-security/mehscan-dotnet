using AstGrep;

namespace Mehscan;

internal sealed record CsharpFileResult(EvidenceCoverage Coverage, List<DotnetEvidence> Evidence, List<DirectPath> Paths);

internal static class CsharpScanner
{
    public static readonly string[] RuleIds = [CsharpDocument.Controller, CsharpDocument.Minimal, CsharpDocument.Grpc,
        CsharpDocument.Hub, CsharpDocument.Wcf, .. CsharpDocument.SerializerRuleIds, .. CsharpDocument.OutputRuleIds, .. CsharpDocument.LegacyRuleIds, .. CsharpDocument.FilesystemRuleIds, .. CsharpDocument.StandaloneRuleIds, .. CsharpDocument.EfSqlRuleIds, .. CsharpDocument.EfPolicyRuleIds, .. CsharpDocument.StreamingRuleIds, .. CsharpDocument.ProcessRuleIds, .. CsharpDocument.DatabaseRuleIds, .. CsharpDocument.ArchiveRuleIds, .. CsharpDocument.IdentityRuleIds, .. CsharpDocument.HttpPolicyRuleIds, .. CsharpDocument.DirectoryRuleIds, CsharpDocument.StateTransition, .. CsharpDocument.RedirectRuleIds, .. CsharpDocument.HttpClientRuleIds];

    public static CsharpFileResult[] Scan(SourceFile[] files, List<SourceFile> discovered, ImpactScope? scope, int jobs)
    {
        if (files.Length == 0) return [];
        // Impact scans resolve declarations across the repository and report only included files.
        var selected = scope?.ResultPolicy == "impact_scope" ? files.Select(f => f.Relative).ToHashSet(StringComparer.Ordinal) : null;
        if (selected != null) files = discovered.Where(f => f.Language == Language.Csharp).ToArray();
        var results = new CsharpFileResult[files.Length];
        var projects = new DotnetProjects(discovered);
        // Index WCF contract interfaces before binding their implementations.
        // Keep ordinary files as UTF-8 snapshots until a worker is ready to analyze their tree.
        var pending = new SourceText?[files.Length];
        var documents = new CsharpDocument?[files.Length];
        var declaresContext = new bool[files.Length];
        var globalImports = new string[]?[files.Length];
        var workers = new ParallelOptions { MaxDegreeOfParallelism = jobs };
        Parallel.For(0, files.Length, workers, i =>
        {
            var file = files[i];
            try
            {
                var source = new SourceText(file);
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
        foreach (var document in documents) document?.IndexContracts(contracts);
        var changes = scope?.ResultPolicy == "changed_locations" ? scope.ChangedFiles.ToDictionary(c => c.Path, StringComparer.Ordinal) : null;
        // Retain query call sites for the EF pass. Other workers release their trees after indexing.
        var models = declaresContext.Contains(true) ? new CsharpDocument.EfModel?[files.Length] : null;
        Parallel.For(0, files.Length, workers, i =>
        {
            var document = documents[i];
            if (pending[i] is {} snapshot)
            {
                document = Parse(i, snapshot);
                pending[i] = null;
            }
            if (document == null) return;
            if (models != null) models[i] = document.ReadEfModel();
            if (selected != null && !selected.Contains(files[i].Relative)) { documents[i] = null; return; }
            if (models != null && document.HasModelOperations()) documents[i] = document;
            else Complete(i, document, null);
        });
        if (models != null)
        {
            var projectModel = new CsharpDocument.EfModel();
            foreach (var model in models) if (model != null) projectModel.Merge(model);
            Parallel.For(0, files.Length, workers, i =>
            {
                if (documents[i] is {} document) Complete(i, document, projectModel);
            });
        }
        return selected == null ? results : results.Where(r => r != null && selected.Contains(r.Coverage.Path)).ToArray();

        void Complete(int i, CsharpDocument document, CsharpDocument.EfModel? model)
        {
            string path = document.File.Relative;
            if (changes == null || changes.ContainsKey(path))
            {
                document.CollectHttp();
                document.CollectRpc(contracts);
                document.CollectSerializers(projects);
                document.CollectHttpPolicy();
                document.CollectStateTransitions();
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
                document.CollectProcessLaunches(fileImports);
                document.CollectStandalone();
                document.AttachRouteEffects();
                document.FilterInvalidSyntax();
                document.LinkRequestValues();
                if (changes?.GetValueOrDefault(path)?.ChangedLines is { Length: > 0 } lines)
                {
                    document.Paths.RemoveAll(p => !p.Steps.Any(step => Scanner.Overlaps(lines, step.Location)));
                    var retained = document.Paths.SelectMany(p => p.Steps).Select(s => s.EvidenceId).OfType<string>().ToHashSet(StringComparer.Ordinal);
                    foreach (var item in document.Evidence.Where(e => Scanner.Overlaps(lines, e.Location)))
                    {
                        retained.Add(item.Id);
                        if (item.RelatedEvidence != null) retained.UnionWith(item.RelatedEvidence);
                    }
                    document.Evidence.RemoveAll(e => !retained.Contains(e.Id));
                }
                document.Evidence.Sort((a, b) => a.Location.Start.ByteOffset != b.Location.Start.ByteOffset
                    ? a.Location.Start.ByteOffset.CompareTo(b.Location.Start.ByteOffset) : string.CompareOrdinal(a.RuleId, b.RuleId));
            }
            string detail = document.HasSyntaxErrors ? "parser produced ERROR or missing nodes; retained evidence outside invalid syntax ranges" :
                "ASP.NET HTTP and RPC parameter bindings, deserialization, response output, logging, classic ASP.NET, filesystem, standalone C# operations and EF model policies";
            results[i] = new(new(path, "csharp", document.HasSyntaxErrors ? "parse_failed" : "scanned", document.Evidence.Count, detail), document.Evidence, document.Paths);
            documents[i] = null;
        }

        CsharpDocument? Parse(int i, SourceText snapshot)
        {
            SyntaxTree tree;
            try { tree = new SyntaxTree(Language.Csharp, snapshot.Bytes); }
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
