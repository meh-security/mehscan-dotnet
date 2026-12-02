namespace Mehscan;

internal static partial class Program
{
    private static void RunScan(string root, Dictionary<string, string> options)
    {
        var repo = new Repository(root);
        var format = options.GetValueOrDefault("--format", "text");
        if (format is not ("text" or "matches" or "matches-text" or "evidence" or "json" or "candidates" or "sarif" or "sarif-candidates")) throw new ArgumentException("Unknown scan format: " + format);
        bool includeTests = options.ContainsKey("--include-tests");
        int jobs = ReadPositiveNumber(options, "--jobs", Math.Min(32, Environment.ProcessorCount));
        ScanProfile? profile = options.ContainsKey("--timings") ? new() : null;
        var changes = ReadChanges(repo, options, "full");
        if (format is "text" or "json" or "candidates" or "sarif" or "sarif-candidates")
        {
            var report = ScanReport.Read(repo, includeTests, jobs, changes, profile);
            if (format == "text") ScanReport.WriteSummary(report, Console.Out);
            else
            {
                if (format != "json") report = ScanCandidates.Build(report);
                if (format is "sarif" or "sarif-candidates") report = Reporting.CandidateSarif.Build(report);
                using (profile?.Measure("report_serialization")) Write(report, OutputContext.Default.JsonObject);
            }
            if (profile != null) WriteTimings(profile.Result());
            return;
        }
        if (format == "evidence")
        {
            var report = Scanner.Evidence(repo, includeTests, jobs, changes, profile, deferLocationFilter: true);
            if (profile != null) WriteTimings(profile.Result());
            if (ScanReport.ProjectChangedEvidence(report) is {} scoped) Write(scoped, OutputContext.Default.JsonObject);
            else Write(report, OutputContext.Default.EvidenceReport);
            return;
        }
        var result = Scanner.Run(repo, includeTests, jobs, changes, profile);
        if (profile != null) WriteTimings(profile.Result());
        if (format == "matches") Write(result, OutputContext.Default.MatchReport);
        else
        {
            if (result.ImpactScope is {} scope)
                Console.WriteLine($"{scope.Strategy} ({scope.ChangedFiles.Length} changed paths, {scope.IncludedFileCount} selected files, result policy {scope.ResultPolicy})");
            foreach (var file in result.Files)
            {
                if (file.Status != "scanned") Console.WriteLine($"{file.Path}: {file.Status} {file.Detail}".TrimEnd());
                foreach (var match in file.Matches)
                    Console.WriteLine($"{file.Path}:{match.Location.Start.Line}:{match.Location.Start.Column} {match.RuleId}");
            }
            Console.WriteLine($"{result.Files.Sum(f => f.Matches.Count)} declarative pattern matches across {result.Files.Length} selected files");
        }
    }
}
