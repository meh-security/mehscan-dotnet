using AstGrep;

namespace Mehscan;

internal sealed record CsharpFileResult(EvidenceCoverage Coverage, List<DotnetEvidence> Evidence, List<DirectPath> Paths);

internal static class CsharpScanner
{
    public static readonly string[] RuleIds = [CsharpDocument.Controller, CsharpDocument.Minimal, CsharpDocument.Grpc,
        CsharpDocument.Hub, CsharpDocument.Wcf, .. CsharpDocument.SerializerRuleIds, .. CsharpDocument.OutputRuleIds, .. CsharpDocument.LegacyRuleIds, .. CsharpDocument.FilesystemRuleIds];

    public static CsharpFileResult[] Scan(SourceFile[] files, List<SourceFile> discovered, ImpactScope? scope, int jobs)
    {
        var results = new CsharpFileResult[files.Length];
        if (files.Length == 0) return results;
        var projects = new DotnetProjects(discovered);
        // Cross-file lookup only needs interface declarations bearing a ServiceContract attribute.
        // Keep ordinary files as UTF-8 snapshots until a worker is ready to analyze their tree.
        var pending = new SourceText?[files.Length];
        var documents = new CsharpDocument?[files.Length];
        var globalImports = new string[]?[files.Length];
        var workers = new ParallelOptions { MaxDegreeOfParallelism = jobs };
        Parallel.For(0, files.Length, workers, i =>
        {
            var file = files[i];
            try
            {
                var source = new SourceText(file);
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
        Parallel.For(0, files.Length, workers, i =>
        {
            var document = documents[i];
            if (pending[i] is {} snapshot)
            {
                document = Parse(i, snapshot);
                pending[i] = null;
            }
            if (document == null) return;
            string path = document.File.Relative;
            if (changes == null || changes.ContainsKey(path))
            {
                document.CollectHttp();
                document.CollectRpc(contracts);
                document.CollectSerializers(projects);
                document.CollectOutput();
                document.CollectLegacyWeb();
                document.CollectFilesystem(fileImports);
                document.LinkRequestValues();
                if (changes?.GetValueOrDefault(path)?.ChangedLines is { Length: > 0 } lines)
                {
                    document.Paths.RemoveAll(p => !p.Steps.Any(step => Scanner.Overlaps(lines, step.Location)));
                    var retained = document.Paths.SelectMany(p => p.Steps).Select(s => s.EvidenceId).OfType<string>().ToHashSet(StringComparer.Ordinal);
                    document.Evidence.RemoveAll(e => !retained.Contains(e.Id) && !Scanner.Overlaps(lines, e.Location));
                }
                document.Evidence.Sort((a, b) => a.Location.Start.ByteOffset != b.Location.Start.ByteOffset
                    ? a.Location.Start.ByteOffset.CompareTo(b.Location.Start.ByteOffset) : string.CompareOrdinal(a.RuleId, b.RuleId));
            }
            results[i] = new(new(path, "csharp", "scanned", document.Evidence.Count, "ASP.NET HTTP and RPC parameter bindings, deserialization, response output, logging, classic ASP.NET and filesystem operations"), document.Evidence, document.Paths);
            documents[i] = null;
        });
        return results;

        CsharpDocument? Parse(int i, SourceText snapshot)
        {
            SyntaxTree tree;
            try { tree = new SyntaxTree(Language.Csharp, snapshot.Bytes); }
            catch (InvalidDataException e)
            {
                results[i] = new(new(files[i].Relative, "csharp", "unreadable", 0, e.Message), [], []);
                return null;
            }
            if (ParseErrors.HasUnsupported(tree))
            {
                results[i] = new(new(files[i].Relative, "csharp", "parse_failed", 0), [], []);
                return null;
            }
            var document = new CsharpDocument(files[i], snapshot, tree);
            document.Index();
            return document;
        }
    }
}
