using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class Evaluation
{
    private static readonly string[] Usage = ["input_tokens", "output_tokens", "requests", "latency_milliseconds"];
    private static readonly string[] Metrics = ["trials", "completed_responses", "error_responses", "missing_responses", "expected_findings",
        "adjudicated_safe_regions", "true_positives", "false_positives", "safe_region_false_positives", "false_negatives", "ignored_predictions",
        "recall_basis_points", "precision_basis_points", "cited_ids", "valid_cited_ids", "citation_accuracy_basis_points",
        "true_positives_with_valid_citation", "citation_coverage_basis_points", ..Usage];

    private sealed record Prediction(string Cwe, string File, ulong Line, string Disposition, string Action, string Layer, string[] Verification, string[] Citations);
    private static Prediction ReadPrediction(JsonElement f)
    {
        var loc = Field(f, "location", JsonValueKind.Object);
        Text(f, "rationale");
        return new(Text(f, "cwe"), Normalize(Text(loc, "path")), Unsigned(loc, "line"), Choice(Text(f, "disposition"), "confirmed", "needs_verification"),
            Choice(Text(f, "recommended_action"), "fix_application", "fix_control_layer", "verify_effective_control"),
            Choice(Text(f, "control_layer"), "application", "framework", "reverse_proxy", "api_gateway", "service_mesh", "platform", "client", "unknown"),
            Strings(f, "verification", true), [..Strings(f, "evidence_ids", true), ..Strings(f, "candidate_ids", true)]);
    }

    private static ulong Unsigned(JsonElement row, string name) => Field(row, name, JsonValueKind.Number).TryGetUInt64(out ulong n)
        ? n : throw new InvalidDataException($"Expected unsigned integer for {name}");

    private static HashSet<string> CitationIds(JsonObject trial)
    {
        var ids = Rows(trial["evidence"]).Concat(Rows(trial["configuration_reviews"])).Select(e => (string)e["id"]!).ToHashSet(StringComparer.Ordinal);
        foreach (var c in Rows(trial["candidates"]))
        {
            ids.Add((string)c["id"]!);
            ids.Add((string)c["source"]!["id"]!);
            ids.Add((string)c["sink"]!["id"]!);
            foreach (var p in Rows(c["protections"])) ids.Add((string)p["id"]!);
        }
        return ids;
    }

    private static JsonObject ScoreMatched(JsonObject pack, Dictionary<string, Case> cases, JsonElement response)
    {
        var report = Report(pack, response);
        var trials = Rows(pack["trials"]).ToArray();
        var ids = trials.Select(t => (string)t["id"]!).ToHashSet(StringComparer.Ordinal);
        var answers = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var item in Field(response, "responses", JsonValueKind.Array).EnumerateArray())
        {
            string id = Text(item, "trial_id");
            Require(ids.Contains(id) && answers.TryAdd(id, item), $"Unknown or duplicate trial {id}");
        }
        var modes = new JsonObject();
        foreach (string mode in Modes) modes[mode] = Counters(Metrics);
        var diagnostics = new JsonArray();
        foreach (var trial in trials)
        {
            string id = (string)trial["id"]!;
            var m = modes[(string)trial["mode"]!]!.AsObject();
            var c = cases[(string)trial["case_id"]!];
            Add(m, "trials"); Add(m, "expected_findings", (ulong)c.Expected.Count); Add(m, "adjudicated_safe_regions", (ulong)c.Safe.Count);
            if (!answers.TryGetValue(id, out var item))
            {
                Add(m, "missing_responses"); Add(m, "false_negatives", (ulong)c.Expected.Count);
                diagnostics.Add((JsonNode)$"missing response for trial {id}");
                continue;
            }
            if (item.TryGetProperty("usage", out var usage))
                foreach (string key in Usage) Add(m, key, Unsigned(usage, key));
            if (item.TryGetProperty("error", out var error)) Require(error.ValueKind is JsonValueKind.Null or JsonValueKind.String, "Invalid provider error");
            var findings = item.TryGetProperty("findings", out _) ? Field(item, "findings", JsonValueKind.Array).EnumerateArray().Select(ReadPrediction).ToArray() : [];
            if (Choice(Text(item, "status"), "completed", "error") == "error")
            {
                Add(m, "error_responses"); Add(m, "false_negatives", (ulong)c.Expected.Count);
                diagnostics.Add((JsonNode)$"trial {id} returned an error");
                continue;
            }
            Add(m, "completed_responses");
            var unmatched = c.Expected.ToList();
            var citations = CitationIds(trial);
            foreach (var f in findings)
            {
                Require((f.Disposition, f.Action) switch { ("confirmed", "fix_application") => f.Layer == "application", ("confirmed", "fix_control_layer") => f.Layer != "unknown",
                    ("needs_verification", "verify_effective_control") => f.Verification.Length > 0 && f.Verification.All(x => !string.IsNullOrWhiteSpace(x)), _ => false },
                    $"Invalid disposition, action or control layer in trial {id}");
                ulong valid = (ulong)f.Citations.Count(citations.Contains);
                Add(m, "cited_ids", (ulong)f.Citations.Length); Add(m, "valid_cited_ids", valid);
                if (f.File == (string?)trial["source"]!["path"])
                {
                    if (c.Ignored.Any(r => r.Contains(f.Line))) { Add(m, "ignored_predictions"); continue; }
                    if (c.Safe.Any(r => r.Cwe == f.Cwe && r.Contains(f.Line))) { Add(m, "safe_region_false_positives"); }
                    else if (unmatched.FindIndex(r => r.Cwe == f.Cwe && r.Disposition == f.Disposition && r.Contains(f.Line)) is >= 0 and var index)
                    {
                        unmatched.RemoveAt(index); Add(m, "true_positives");
                        if (valid > 0) Add(m, "true_positives_with_valid_citation");
                        continue;
                    }
                }
                Add(m, "false_positives");
            }
            Add(m, "false_negatives", (ulong)unmatched.Count);
        }
        foreach (var (_, node) in modes)
        {
            var m = node!.AsObject();
            ulong tp = (ulong)m["true_positives"]!;
            static ulong Ratio(ulong n, ulong d) => d == 0 ? 0 : (ulong)((UInt128)n * 10000 / d);
            m["recall_basis_points"] = Ratio(tp, tp + (ulong)m["false_negatives"]!);
            m["precision_basis_points"] = Ratio(tp, tp + (ulong)m["false_positives"]!);
            m["citation_accuracy_basis_points"] = Ratio((ulong)m["valid_cited_ids"]!, (ulong)m["cited_ids"]!);
            m["citation_coverage_basis_points"] = Ratio((ulong)m["true_positives_with_valid_citation"]!, tp);
        }
        report["modes"] = modes;
        if (diagnostics.Count > 0) report["diagnostics"] = diagnostics;
        return report;
    }
}
