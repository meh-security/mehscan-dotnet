namespace Mehscan;

internal static class TemplateScanner
{
    public static bool Supports(string path) => Path.GetExtension(path).ToLowerInvariant() is ".cshtml" or ".razor" or ".aspx" or ".ascx";
    private static bool WebFormsFile(string path) => Path.GetExtension(path).ToLowerInvariant() is ".aspx" or ".ascx";

    public static TemplateResult[] Scan(SourceFile[] files, ImpactScope? scope, int jobs)
    {
        var reports = new TemplateResult[files.Length];
        var changes = scope?.ResultPolicy == "changed_locations" ? scope.ChangedFiles.ToDictionary(c => c.Path, StringComparer.Ordinal) : null;
        Parallel.For(0, files.Length, new ParallelOptions { MaxDegreeOfParallelism = jobs }, i =>
        {
            var file = files[i];
            bool webForms = WebFormsFile(file.Relative);
            string language = webForms ? "webforms" : "razor";
            try
            {
                var doc = new TemplateDocument(file, webForms);
                if (changes == null || changes.ContainsKey(file.Relative))
                {
                    if (webForms) WebForms.Collect(doc);
                    else Razor.Collect(doc);
                    if (changes?.GetValueOrDefault(file.Relative)?.ChangedLines is { Length: > 0 } lines)
                    {
                        doc.Paths.RemoveAll(p => !p.Steps.Any(s => Scanner.Overlaps(lines, s.Location)));
                        var keep = doc.Paths.SelectMany(p => p.Steps).Select(s => s.EvidenceId).ToHashSet(StringComparer.Ordinal);
                        doc.Evidence.RemoveAll(e => !Scanner.Overlaps(lines, e.Location) && !keep.Contains(e.Id));
                    }
                }
                doc.Evidence.Sort((a, b) => a.Location.Start.ByteOffset != b.Location.Start.ByteOffset
                    ? a.Location.Start.ByteOffset.CompareTo(b.Location.Start.ByteOffset) : string.CompareOrdinal(a.RuleId, b.RuleId));
                reports[i] = new(new(file.Relative, language, "scanned", doc.Evidence.Count,
                    webForms ? "specialized WebForms inline-output scan; no full ASPX parser" :
                    "specialized Razor escape-hatch scan; no full Razor parser"), doc.Evidence, doc.Paths);
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                reports[i] = new(new(file.Relative, language, "unreadable", 0, e.Message), [], []);
            }
        });
        return reports;
    }
}
