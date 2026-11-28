using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using YamlDotNet.RepresentationModel;
using static Mehscan.BenchmarkManifest;

namespace Mehscan;

internal static partial class ScanBenchmark
{
    private static readonly string[] Languages = ["csharp", "java", "javascript", "typescript", "tsx", "python", "go"];
    private static readonly string[] Metrics = ["positive_sources", "positive_sinks", "negative_sinks", "direct_paths", "propagated_paths", "protected_paths", "unknown_paths", "negative_paths"];
    private sealed record Case(string Id, string Fixture, HashSet<string> Sources, HashSet<string> Sinks, string[] Cwes, ulong Depth,
        ulong Scanned, ulong Failed, bool Deterministic, JsonObject Languages, string[] Limits);

    internal static void Run(ReadOnlySpan<string> args)
    {
        if (args.Contains("--help") || args.Contains("-h"))
        {
            Console.WriteLine("mehscan benchmark [ROOT] [--manifest PATH] [--include-optional] [--format text|json]");
            return;
        }
        string? root = null, manifest = null;
        string format = "text";
        bool optional = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--include-optional": optional = true; break;
                case "--manifest":
                    if (++i == args.Length) throw new ArgumentException("Expected --manifest PATH");
                    manifest = args[i];
                    break;
                case "--format":
                    if (++i == args.Length) throw new ArgumentException("Expected --format text|json");
                    format = args[i];
                    if (format is not ("json" or "text")) throw new ArgumentException("Benchmark format must be text or json");
                    break;
                default:
                    if (args[i].StartsWith('-') || root != null) throw new ArgumentException("Unexpected benchmark argument");
                    root = args[i];
                    break;
            }
        }
        root = ChangedPaths.Resolve(Path.GetFullPath(root ?? "."));
        var data = Load(root, manifest ?? "benchmarks/v2-sast.yml");
        Require(data.Count("version") == 1, "Unsupported benchmark version");
        var cases = data.Seq("cases").Select(ReadCase).ToArray();
        var corpora = data.Seq("optional_corpora", true).Select(ReadCorpus).ToArray();
        var ids = cases.Select(c => c.Id).Concat(corpora.Select(c => c.Id)).ToArray();
        Require(cases.Length > 0 && ids.All(id => !string.IsNullOrWhiteSpace(id)) && ids.Distinct().Count() == ids.Length, "Benchmark requires distinct case IDs and at least one fixture");
        if (data.Has("profiles"))
            foreach (var (_, profile) in data.Map("profiles")) ReadMetrics(profile);
        var fixtures = Rows(cases.Select(c => Measure(root, c)));
        var additional = optional ? Rows(corpora.Select(c => Measure(root, c))) : new JsonArray();
        var unsupported = Strings(data.Strings("known_unsupported", true));
        bool passed = fixtures.Concat(additional).All(r => (bool)r!["passed"]!);
        var report = new JsonObject { ["manifest_version"] = 1, ["passed"] = passed, ["optional_corpora_included"] = optional, ["cases"] = fixtures,
            ["optional_corpora"] = additional, ["known_unsupported"] = unsupported };
        if (format == "json") JsonOutput.WriteResult(report, OutputContext.Default.JsonObject, null);
        else
        {
            Console.WriteLine("benchmark manifest: v1");
            Console.WriteLine($"passed: {passed.ToString().ToLowerInvariant()}");
            foreach (var row in fixtures.Concat(additional))
            {
                Console.WriteLine($"{row!["id"]}: {((bool)row["passed"]! ? "passed" : "failed")} ({row["elapsed_milliseconds"]} ms)");
                foreach (var error in row["mismatches"]!.AsArray()) Console.WriteLine($"  mismatch: {error}");
                if (row["truth"] is {} truth) Console.WriteLine($"  truth: {truth["true_positives"]} TP, {truth["false_negatives"]} FN, {truth["false_positives"]} FP, {truth["true_negatives"]} TN ({truth["cases"]} cases; baseline {((bool)truth["baseline_matched"]! ? "matched" : "changed")})");
            }
            Console.WriteLine($"known unsupported cases: {unsupported.Count}");
        }
        if (!passed) throw new InvalidDataException("benchmark expectations did not match");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidDataException(message);
    }
    private static IEnumerable<JsonNode> Items(JsonNode parent, string field) => (parent[field] as JsonArray ?? []).Select(n => n!);
    private static JsonArray Rows(IEnumerable<JsonObject> rows) => new(rows.Cast<JsonNode?>().ToArray());
    private static JsonArray Strings(IEnumerable<string> values) => ScanReport.Strings(values);
    private static string Pascal(string value) => string.Concat(value.Split('_').Select(w => char.ToUpperInvariant(w[0]) + w[1..]));
    private static JsonObject ReadMetrics(YamlNode? row) => new(Metrics.Select(k => KeyValuePair.Create(k, (JsonNode?)(JsonNode)(row?.Count(k) ?? 0UL))));
    private static Case ReadCase(YamlNode data)
    {
        var sources = data.Strings("additional_source_capabilities", true).Append(data.Text("source_capability")).Select(Capability).ToArray();
        var sinks = data.Strings("sink_capabilities").Select(Capability).ToHashSet();
        var cwes = data.Strings("cwe_candidates");
        var expected = data.Map("expected");
        var languages = expected.Map("languages");
        Require(sinks.Count > 0 && cwes.Length > 0 && sources.Distinct().Count() == sources.Length && languages.Children.Count == Languages.Length, "Invalid benchmark case expectations");
        var stats = new JsonObject(Languages.Select(k => KeyValuePair.Create(k, (JsonNode?)ReadMetrics(languages.Map(k)))));
        bool deterministic = !expected.Has("deterministic") || expected.Text("deterministic") switch { "true" => true, "false" => false, _ => throw new InvalidDataException("Invalid rescan expectation") };
        return new(data.Text("id"), data.Text("fixture"), sources.ToHashSet(), sinks, cwes, data.Count("maximum_propagation_depth", 4),
            expected.Count("scanned"), expected.Count("parse_failed"), deterministic, stats, data.Strings("known_unsupported", true));
    }

    private static JsonObject Scan(string path) => ScanReport.Read(new Repository(path), false, Math.Min(32, Environment.ProcessorCount), null);

    private static string? Language(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".cs" => "csharp", ".java" => "java", ".js" => "javascript", ".ts" => "typescript", ".tsx" => "tsx", ".py" => "python", ".go" => "go", _ => null
    };

    private static JsonObject Measure(string root, Case fixture)
    {
        string dir = Resolve(root, fixture.Fixture);
        long start = Stopwatch.GetTimestamp();
        var report = Scan(dir);
        long ms = (long)Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        var second = Scan(dir);
        bool stable = new[] { "coverage", "evidence", "security_paths" }.All(k => JsonNode.DeepEquals(report[k], second[k]));
        var counts = new JsonObject(Languages.Select(k => KeyValuePair.Create(k, (JsonNode?)ReadMetrics(null))));
        void Add(string language, string metric)
        {
            var entry = counts[language]!;
            entry[metric] = (ulong)entry[metric]! + 1;
        }
        var evidence = Items(report, "evidence").ToDictionary(n => (string)n["id"]!);
        foreach (var item in evidence.Values)
        {
            string file = (string)item["location"]!["path"]!;
            if (Language(file) is not {} language) continue;
            string cap = (string)item["capability"]!;
            if (file.StartsWith("positive/", StringComparison.Ordinal))
            {
                if (fixture.Sources.Contains(cap)) Add(language, "positive_sources");
                if (fixture.Sinks.Contains(cap)) Add(language, "positive_sinks");
            }
            else if (file.StartsWith("negative/", StringComparison.Ordinal) && fixture.Sinks.Contains(cap)) Add(language, "negative_sinks");
        }
        var invalidPaths = new List<string>();
        foreach (var path in Items(report, "security_paths").Where(p => fixture.Sinks.Contains((string)p["capability"]!) && Items(p, "cwe_candidates").Select(n => n.GetValue<string>()).SequenceEqual(fixture.Cwes)))
        {
            var steps = Items(path, "steps").ToArray();
            if (steps.LastOrDefault()?["location"]?["path"] is {} file && Language(file.GetValue<string>()) is {} language)
            {
                Add(language, (string)path["state"]! + "_paths");
                if (steps.Any(step => ((string)step["location"]!["path"]!).StartsWith("negative/", StringComparison.Ordinal))) Add(language, "negative_paths");
            }
            void Check(bool ok, string error) { if (!ok) invalidPaths.Add($"{path["id"]} {error}"); }
            if (!evidence.TryGetValue((string)path["source_evidence_id"]!, out var source)) { Check(false, "references a missing source"); continue; }
            if (!evidence.TryGetValue((string)path["sink_evidence_id"]!, out var sink)) { Check(false, "references a missing sink"); continue; }
            Check(fixture.Sources.Contains((string)source["capability"]!), "has the wrong source capability");
            Check(fixture.Sinks.Contains((string)sink["capability"]!), "has the wrong sink capability");
            Check(JsonNode.DeepEquals(path["capability"], sink["capability"]), "does not match its sink capability");
            Check((ulong)path["provenance"]!["maximum_propagation_depth"]! == fixture.Depth, "has an unexpected propagation bound");
            Check((string?)steps.FirstOrDefault()?["kind"] == "source" && (string?)steps.LastOrDefault()?["kind"] == "sink", "has invalid terminal steps");
            if (steps.Length > 0)
            {
                Check(JsonNode.DeepEquals(steps[0]["evidence_id"], source["id"]) && (JsonNode.DeepEquals(steps[0]["location"], source["location"]) ||
                    JsonNode.DeepEquals(steps[0]["location"], source["captures"]?["controller_source"]?["location"])), "has an inconsistent source step");
                Check(JsonNode.DeepEquals(steps[^1]["evidence_id"], sink["id"]) && JsonNode.DeepEquals(steps[^1]["location"], sink["location"]), "has an inconsistent sink step");
            }
            var protections = Items(path, "protection_evidence_ids").Select(n => n.GetValue<string>()).ToArray();
            Check(steps.Where(s => (string?)s["kind"] == "protection" && s["evidence_id"] != null).Select(s => (string)s["evidence_id"]!).SequenceEqual(protections) &&
                protections.All(evidence.ContainsKey), "has inconsistent protection links");
        }
        var totals = report["coverage"]!["totals"]!;
        ulong scanned = ulong.Parse(totals["scanned"]!.ToString(), CultureInfo.InvariantCulture), failed = ulong.Parse(totals["parse_failed"]!.ToString(), CultureInfo.InvariantCulture);
        List<string> errors = [];
        if (scanned != fixture.Scanned) errors.Add($"scanned files: expected {fixture.Scanned}, observed {scanned}");
        if (failed != fixture.Failed) errors.Add($"parse failures: expected {fixture.Failed}, observed {failed}");
        if (stable != fixture.Deterministic) errors.Add($"deterministic rescan: expected {fixture.Deterministic.ToString().ToLowerInvariant()}, observed {stable.ToString().ToLowerInvariant()}");
        static string Stats(JsonNode node) => "LanguageExpectation { " + string.Join(", ", Metrics.Select(k => k + ": " + node[k])) + " }";
        foreach (string language in Languages)
            if (!JsonNode.DeepEquals(counts[language], fixture.Languages[language])) errors.Add($"{Pascal(language)}: expected {Stats(fixture.Languages[language]!)}, observed {Stats(counts[language]!)}");
        errors.AddRange(invalidPaths);
        return new() { ["id"] = fixture.Id, ["fixture"] = fixture.Fixture, ["passed"] = errors.Count == 0, ["elapsed_milliseconds"] = ms,
            ["actual"] = new JsonObject { ["scanned"] = scanned, ["parse_failed"] = failed, ["deterministic"] = stable, ["languages"] = counts },
            ["mismatches"] = Strings(errors), ["known_unsupported"] = Strings(fixture.Limits) };
    }
}
