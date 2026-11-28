namespace Mehscan;

internal static class TemplateScanner
{
    internal static readonly string[] Extensions = [".cshtml", ".razor", ".aspx", ".ascx"];
    public static bool Supports(string path) => Extensions.Contains(Path.GetExtension(path), StringComparer.OrdinalIgnoreCase);
    private static bool WebFormsFile(string path) => Path.GetExtension(path).ToLowerInvariant() is ".aspx" or ".ascx";

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        var reports = new FileEvidence<DotnetEvidence>[files.Length];
        var changes = context.Changes;
        Parallel.For(0, files.Length, context.Workers, i =>
        {
            using var time = context.Profile?.Measure("analysis");
            var file = files[i];
            bool webForms = WebFormsFile(file.Relative);
            string language = webForms ? "webforms" : "razor";
            try
            {
                TemplateDocument doc;
                using (context.Profile?.Measure("parse_context")) doc = new TemplateDocument(file, webForms, context.Profile);
                if (changes == null || changes.ContainsKey(file.Relative))
                {
                    using var scan = context.Profile?.Measure("summaries");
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
        List<string> rules = [];
        if (reports.Any(f => f.Coverage.Language == "razor")) rules.AddRange(Razor.RuleIds);
        if (reports.Any(f => f.Coverage.Language == "webforms")) rules.AddRange(WebForms.RuleIds);
        return new(reports, [.. rules]);
    }
}
