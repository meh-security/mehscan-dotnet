using AstGrep;

namespace Mehscan;

internal sealed record CsharpFileResult(EvidenceCoverage Coverage, List<DotnetEvidence> Evidence);

internal static class CsharpScanner
{
    public static readonly string[] RuleIds = [CsharpDocument.Controller, CsharpDocument.Minimal, CsharpDocument.Grpc,
        CsharpDocument.Hub, CsharpDocument.Wcf];

    public static CsharpFileResult[] Scan(SourceFile[] files, ImpactScope? scope, int jobs)
    {
        var results = new CsharpFileResult[files.Length];
        if (files.Length == 0) return results;
        var documents = new CsharpDocument?[files.Length];
        var workers = new ParallelOptions { MaxDegreeOfParallelism = jobs };
        Parallel.For(0, files.Length, workers, i =>
        {
            var file = files[i];
            try
            {
                var source = new SourceText(file);
                var tree = new SyntaxTree(Language.Csharp, source.Bytes);
                if (ParseErrors.HasUnsupported(tree))
                {
                    results[i] = new(new(file.Relative, "csharp", "parse_failed", 0), []);
                    return;
                }
                var document = new CsharpDocument(file, source, tree);
                document.Index();
                documents[i] = document;
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                results[i] = new(new(file.Relative, "csharp", "unreadable", 0, e.Message), []);
            }
        });
        var contracts = new Dictionary<string, HashSet<string>?>(StringComparer.Ordinal);
        foreach (var document in documents) document?.IndexContracts(contracts);
        var changes = scope?.ResultPolicy == "changed_locations" ? scope.ChangedFiles.ToDictionary(c => c.Path, StringComparer.Ordinal) : null;
        Parallel.For(0, files.Length, workers, i =>
        {
            if (documents[i] is not {} document) return;
            string path = document.File.Relative;
            if (changes == null || changes.ContainsKey(path))
            {
                document.CollectHttp();
                document.CollectRpc(contracts);
                if (changes?.GetValueOrDefault(path)?.ChangedLines is { Length: > 0 } lines)
                    document.Evidence.RemoveAll(e => !Scanner.Overlaps(lines, e.Location));
                document.Evidence.Sort((a, b) => a.Location.Start.ByteOffset != b.Location.Start.ByteOffset
                    ? a.Location.Start.ByteOffset.CompareTo(b.Location.Start.ByteOffset) : string.CompareOrdinal(a.RuleId, b.RuleId));
            }
            results[i] = new(new(path, "csharp", "scanned", document.Evidence.Count, "ASP.NET HTTP and RPC parameter bindings"), document.Evidence);
            documents[i] = null;
        });
        return results;
    }
}
