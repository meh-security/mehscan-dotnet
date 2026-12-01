using AstGrep;

namespace Mehscan;


internal static class RubyScanner
{
    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        var selected = context.IsImpactScan ? files.Select(file => file.Relative).ToHashSet(StringComparer.Ordinal) : null;
        if (selected != null) files = context.Discovered.Where(file => file.Language == Language.Ruby).ToArray();
        var documents = new RubySyntax?[files.Length];
        var reports = new FileEvidence<RubyEvidence>[files.Length];
        var workers = context.Workers;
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

        var changes = context.Changes;
        Parallel.For(0, files.Length, workers, i =>
        {
            if (selected != null && !selected.Contains(files[i].Relative)) return;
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
        return new(selected == null ? reports : reports.Where((_, i) => selected.Contains(files[i].Relative)).ToArray(), RubyOperations.RuleIds);
    }
}
