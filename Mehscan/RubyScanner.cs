using AstGrep;

namespace Mehscan;

internal sealed record RubyFileResult(EvidenceCoverage Coverage, List<RubyEvidence> Evidence, List<DirectPath> Paths);

internal static class RubyScanner
{
    public static RubyFileResult[] Scan(SourceFile[] files, ImpactScope? scope, int jobs)
    {
        if (files.Length == 0) return [];
        var documents = new RubySyntax?[files.Length];
        var reports = new RubyFileResult[files.Length];
        var workers = new ParallelOptions { MaxDegreeOfParallelism = jobs };
        Parallel.For(0, files.Length, workers, i =>
        {
            var file = files[i];
            try
            {
                var source = new SourceText(file);
                var tree = new SyntaxTree(Language.Ruby, source.Bytes);
                if (ParseErrors.HasUnsupported(tree))
                    reports[i] = new(new(file.Relative, "ruby", "parse_failed", 0), [], []);
                else documents[i] = new(source, tree);
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                reports[i] = new(new(file.Relative, "ruby", "unreadable", 0, e.Message), [], []);
            }
        });

        var project = new RubyProject();
        foreach (var document in documents)
            if (document != null) project.Index(document);
        project.FinishIndex();

        var changes = scope?.ResultPolicy == "changed_locations"
            ? scope.ChangedFiles.ToDictionary(f => f.Path, StringComparer.Ordinal) : null;
        Parallel.For(0, files.Length, workers, i =>
        {
            if (documents[i] is not {} syntax) return;
            string path = files[i].Relative;
            List<RubyEvidence> evidence = [];
            List<DirectPath> paths = [];
            if (changes == null || changes.ContainsKey(path))
            {
                new RubyOperations(syntax, project).Collect(evidence, paths);
                if (changes?.GetValueOrDefault(path)?.ChangedLines is { Length: > 0 } lines)
                {
                    paths.RemoveAll(p => !p.Steps.Any(s => Scanner.Overlaps(lines, s.Location)));
                    var keep = paths.SelectMany(p => p.Steps).Select(s => s.EvidenceId).ToHashSet(StringComparer.Ordinal);
                    evidence.RemoveAll(e => !Scanner.Overlaps(lines, e.Location) && !keep.Contains(e.Id));
                }
            }
            reports[i] = new(new(path, "ruby", "scanned", evidence.Count), evidence, paths);
            documents[i] = null;
        });
        return reports;
    }
}
