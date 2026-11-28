using System.Diagnostics;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using YamlDotNet.RepresentationModel;
using static Mehscan.BenchmarkManifest;

namespace Mehscan;

internal static partial class ScanBenchmark
{
    private static readonly string[] CoverageFields = ["discovered", "scanned", "secret_scanned", "ignored", "unsupported", "parse_failed"];
    private sealed record Corpus(string Id, string Root, JsonObject Baseline, JsonArray Truth, string[] Limits);

    private static Corpus ReadCorpus(YamlNode node)
    {
        var expected = node.Map("expected");
        var baseline = new JsonObject();
        foreach (string field in CoverageFields.Concat(["evidence", "security_paths"])) baseline[field] = expected.Count(field);
        foreach (string name in new[] { "capability_evidence", "path_cwes" })
        {
            var map = new JsonObject();
            if (expected.Has(name))
            {
                var values = expected.Map(name);
                var fields = values.Children.Keys.Select(k => Scalar(k, name));
                fields = name == "capability_evidence" ? fields.OrderBy(k => FindingContract.FamilyOrder.Value[Capability(k)]) : fields.Order(ChangedSnapshot.PathOrder);
                foreach (string key in fields) map[key] = values.Count(key);
            }
            baseline[name] = map;
        }
        var truth = new JsonArray();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in node.Seq("truth_cases", true))
        {
            string id = entry.Text("id"), file = entry.Text("file"), cwe = entry.Text("cwe"), kind = entry.Text("disposition"), reason = entry.Text("reason");
            ulong line = entry.Count("line");
            Require(ids.Add(id) && new[] { id, file, cwe, reason }.All(s => !string.IsNullOrWhiteSpace(s)) && line > 0 && kind is "vulnerable" or "safe", "Invalid optional corpus truth case");
            var row = new JsonObject { ["id"] = id, ["file"] = NormalizeFile(file), ["line"] = line, ["cwe"] = cwe, ["capability"] = Capability(entry.Text("capability")) };
            foreach (string name in new[] { "source_line", "source_column" })
                if (entry.Has(name))
                {
                    ulong position = entry.Count(name);
                    Require(position > 0, "Invalid truth case source position");
                    row[name] = position;
                }
            row["disposition"] = kind;
            row["expected_paths"] = entry.Count("expected_paths");
            row["reason"] = reason;
            truth.Add((JsonNode)row);
        }
        return new(node.Text("id"), node.Text("root"), baseline, truth, node.Strings("known_unsupported", true));
    }

    private static string NormalizeFile(string path)
    {
        path = path.Replace('\\', '/');
        int start = 0;
        while (path.AsSpan(start).StartsWith("./", StringComparison.Ordinal)) start += 2;
        return path[start..];
    }

    private static JsonObject Measure(string root, Corpus corpus)
    {
        var result = new JsonObject { ["id"] = corpus.Id, ["root"] = corpus.Root, ["passed"] = false, ["elapsed_milliseconds"] = 0 };
        string resolved;
        try { resolved = Resolve(root, corpus.Root); }
        catch (Exception e) when (e is InvalidDataException or ArgumentException or IOException or UnauthorizedAccessException)
        {
            result["mismatches"] = Strings([e.Message]);
            result["known_unsupported"] = Strings(corpus.Limits);
            return result;
        }
        long start = Stopwatch.GetTimestamp();
        var scan = Scan(resolved);
        result["elapsed_milliseconds"] = (long)Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        var actual = new JsonObject();
        foreach (string field in CoverageFields) actual[field] = scan["coverage"]!["totals"]![field]?.DeepClone() ?? (JsonNode)0;
        var evidence = Items(scan, "evidence").ToArray();
        var paths = Items(scan, "security_paths").ToArray();
        actual["evidence"] = evidence.Length;
        actual["security_paths"] = paths.Length;
        actual["capability_evidence"] = new JsonObject(corpus.Baseline["capability_evidence"]!.AsObject()
            .Select(p => KeyValuePair.Create(p.Key, (JsonNode?)(JsonNode)evidence.Count(e => (string)e["capability"]! == p.Key))));
        actual["path_cwes"] = new JsonObject(paths.SelectMany(p => Items(p, "cwe_candidates")).Select(n => n.GetValue<string>())
            .GroupBy(c => c).OrderBy(g => g.Key, ChangedSnapshot.PathOrder).Select(g => KeyValuePair.Create(g.Key, (JsonNode?)(JsonNode)g.Count())));
        var errors = new List<string>();
        if (!JsonNode.DeepEquals(actual, corpus.Baseline))
            errors.Add($"corpus baseline differs: expected {FormatBaseline(corpus.Baseline)}, observed {FormatBaseline(actual)}");
        var truth = new JsonArray();
        int tp = 0, fp = 0, fn = 0, tn = 0;
        foreach (var item in corpus.Truth)
        {
            var entry = item!.DeepClone().AsObject();
            bool vulnerable = (string)entry["disposition"]! == "vulnerable";
            int count = paths.Count(p => Matches(p, entry));
            bool matched = (ulong)entry["expected_paths"]! == (ulong)count;
            entry["observed_paths"] = count;
            if (vulnerable && count > 0) { entry["classification"] = "true_positive"; tp++; }
            else if (vulnerable) { entry["classification"] = "false_negative"; fn++; }
            else if (count > 0) { entry["classification"] = "false_positive"; fp++; }
            else { entry["classification"] = "true_negative"; tn++; }
            entry["baseline_matched"] = matched;
            if (!matched) errors.Add($"truth case {entry["id"]}: expected {entry["expected_paths"]} paths, observed {count}");
            truth.Add((JsonNode)entry);
        }
        result["passed"] = errors.Count == 0;
        result["actual"] = actual;
        result["mismatches"] = Strings(errors);
        result["known_unsupported"] = Strings(corpus.Limits);
        result["truth"] = new JsonObject { ["cases"] = truth.Count, ["vulnerable_cases"] = tp + fn, ["safe_cases"] = tn + fp, ["true_positives"] = tp, ["false_negatives"] = fn,
            ["false_positives"] = fp, ["true_negatives"] = tn, ["recall_basis_points"] = Ratio(tp, tp + fn), ["precision_basis_points"] = Ratio(tp, tp + fp),
            ["baseline_matched"] = truth.All(r => (bool)r!["baseline_matched"]!), ["results"] = truth };
        return result;
    }

    private static bool Matches(JsonNode path, JsonNode expected)
    {
        if (!JsonNode.DeepEquals(path["capability"], expected["capability"]) || !Items(path, "cwe_candidates").Any(n => JsonNode.DeepEquals(n, expected["cwe"]))) return false;
        if (path["steps"] is not JsonArray { Count: > 0 } steps) return false;
        var first = steps[0]!["location"]!["start"]!;
        var last = steps[^1]!["location"]!;
        ulong line = (ulong)expected["line"]!;
        return (expected["source_line"] == null || JsonNode.DeepEquals(expected["source_line"], first["line"])) &&
            (expected["source_column"] == null || JsonNode.DeepEquals(expected["source_column"], first["column"])) &&
            NormalizeFile((string)last["path"]!) == (string)expected["file"]! && (ulong)last["start"]!["line"]! <= line && line <= (ulong)last["end"]!["line"]!;
    }

    private static long Ratio(int numerator, int denominator) => denominator == 0 ? 0 : (long)numerator * 10000 / denominator;
    private static string FormatBaseline(JsonObject baseline)
    {
        var fields = CoverageFields.Concat(["evidence", "security_paths"]).Select(k => k + ": " + baseline[k]).ToList();
        foreach (string name in new[] { "capability_evidence", "path_cwes" })
            fields.Add(name + ": {" + string.Join(", ", baseline[name]!.AsObject().Select(p =>
                (name == "capability_evidence" ? Pascal(p.Key) : ((JsonNode)p.Key).ToJsonString()) + ": " + p.Value)) + "}");
        return "CorpusExpectation { " + string.Join(", ", fields) + " }";
    }
}
