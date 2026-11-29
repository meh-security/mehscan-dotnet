using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class Program
{
    private static void Report(ReadOnlySpan<string> args)
    {
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i < args.Length; i += 2)
        {
            string key = args[i];
            if (key is not ("--close-receipt" or "--project-run" or "--format" or "--output" or "--project" or "--revision" or "--scope-label" or "--sarif-category" or "--sarif-run-id" or "--run" or "--responses" or "--source-root" or "--allow-partial" or "--reviewer" or "--include-dismissed"))
                throw new ArgumentException($"Unexpected report argument {key}");
            if (i + 1 == args.Length || args[i + 1].StartsWith('-') || !options.TryAdd(key, args[i + 1])) throw new ArgumentException($"Missing or repeated report argument {key}");
        }
        string format = options.GetValueOrDefault("--format") ?? "json";
        if (format is not ("json" or "json-sarif" or "sarif" or "markdown" or "md")) throw new ArgumentException($"Unsupported report format {format}");
        string? category = options.GetValueOrDefault("--sarif-category"), runId = options.GetValueOrDefault("--sarif-run-id");
        ClosedReport.ValidateAutomation(category ?? "mehscan/triaged", runId);
        JsonObject report;
        if (options.TryGetValue("--close-receipt", out var receipt))
        {
            if (options.Keys.Any(key => key is "--run" or "--project-run" or "--responses" or "--allow-partial" or "--source-root" or "--reviewer" or "--include-dismissed"))
                throw new ArgumentException("Run options require --run DIR");
            report = ClosedReport.ReadReceipt(ClosedReport.ReadCloseBinding(receipt), format is "json" or "json-sarif");
        }
        else
        {
            string? sourceRoot = options.GetValueOrDefault("--source-root");
            string? directory = options.GetValueOrDefault("--run");
            if (options.TryGetValue("--project-run", out var projectRun))
            {
                if (sourceRoot != null || directory != null) throw new ArgumentException("--project-run supplies the source root and run directory");
                var project = ProjectReceipt.Open(projectRun);
                sourceRoot = project.SourceRoot;
                directory = project.Run;
            }
            if (directory == null) throw new ArgumentException("Expected --run DIR, --project-run FILE or --close-receipt FILE");
            report = ReviewBundles.FindingReport(directory, options.GetValueOrDefault("--responses"), sourceRoot,
                BooleanOption("--allow-partial"), BooleanOption("--include-dismissed"), options.GetValueOrDefault("--reviewer"));
        }
        bool BooleanOption(string key) => options.GetValueOrDefault(key) switch
        {
            null or "false" => false, "true" => true, _ => throw new ArgumentException($"Expected true or false for {key}")
        };
        ClosedReport.ApplyPresentation(report, category, runId, options.GetValueOrDefault("--scope-label"),
            options.GetValueOrDefault("--project"), options.GetValueOrDefault("--revision"));

        string? output = options.GetValueOrDefault("--output");
        if (format is "markdown" or "md")
        {
            string markdown = ClosedReport.Markdown(report);
            if (output == null) Console.Write(markdown);
            else File.WriteAllText(output, markdown);
            return;
        }
        JsonObject value = format switch
        {
            "sarif" => ClosedReport.Sarif(report),
            "json-sarif" => new JsonObject { ["report"] = report, ["sarif"] = ClosedReport.Sarif(report) },
            _ => report
        };
        ReviewBundles.MakePortable(value);
        WriteResult(value, OutputContext.Default.JsonObject, output);
    }
}
