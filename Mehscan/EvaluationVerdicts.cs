using System.Text.Json;
using System.Text.Json.Nodes;
using YamlDotNet.RepresentationModel;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static JsonObject EvaluationJobs(string root, int context) => BuildJobs(root, null, 0, context, false, null, null, false, out _);
    internal static string VerdictPackId(JsonArray identity) => EvidenceId.Hash("review-evalpack-", WireJson(identity));
    internal static void ValidateEvaluationVerdict(JsonObject result) => ValidateVerdict(result, (string)result["decision"]!);
}

internal static partial class Evaluation
{
    private sealed record VerdictCase(string Id, string Language, string Class, string Decision, string[] Confidence, JsonObject Payload);

    private static JsonObject Verdicts(string root, YamlNode manifest, JsonElement? responses)
    {
        string suite = manifest.Text("id"), goal = Nonempty(manifest, "goal");
        ulong context = manifest.Count("context_lines", 10);
        Require(context is >= 1 and <= 50, "Expected 1–50 context lines");
        Dictionary<string, JsonObject> jobs = new(StringComparer.Ordinal);
        Dictionary<string, VerdictCase> cases = new(StringComparer.Ordinal);
        var payloads = new JsonArray();
        JsonObject? contract = null;
        foreach (var row in manifest.Seq("cases"))
        {
            string id = Nonempty(row, "id"), dir = BenchmarkManifest.Resolve(root, Nonempty(row, "root"));
            string path = Nonempty(row, "path"), lang = Choice(row.Text("language"), Languages);
            string kind = Choice(row.Text("review_kind"), "security_path", "observation");
            string cls = Choice(row.Text("reviewability"), Classes), decision = Choice(row.Text("expected_decision"), Decisions);
            string[] confidence = row.Strings("allowed_confidence").Select(x => Choice(x, Confidence)).ToArray();
            ulong line = row.Count("line");
            Require(!cases.ContainsKey(id) && line > 0 && confidence.Length > 0 && (cls != "external_context" || decision == "needs_review"), $"Invalid verdict case {id}");
            string? rule = OptionalText(row, "rule_id");
            if (!jobs.TryGetValue(dir, out var job)) jobs.Add(dir, job = ReviewBundles.EvaluationJobs(dir, (int)context));
            contract ??= job["triage_contract"]!.DeepClone().AsObject();
            bool At(JsonNode loc) => (string?)loc["path"] == path && (ulong?)loc["start"]?["line"] == line;
            bool Rule(JsonNode e) => rule == null || (string?)e["rule_id"] == rule;
            var matches = Rows(job[kind == "security_path" ? "reviews" : "observation_reviews"]).Where(r =>
                (string?)r["language"] == lang && (kind == "security_path" ? r["candidate"] is {} c && At(c["primary_location"]!) &&
                    (Rule(c["source"]!) || Rule(c["sink"]!) || Rows(c["protections"]).Any(Rule)) :
                    Rows(r["evidence"]).Any(e => At(e["location"]!) && Rule(e)))).ToArray();
            Require(matches.Length == 1, $"Verdict case {id} selected {matches.Length} reviews, expected one");
            var review = matches[0];
            var payload = new JsonObject { ["case_id"] = id, ["language"] = lang, ["review_id"] = (string?)review["id"],
                ["review_kind"] = kind, ["review"] = review.DeepClone() };
            cases.Add(id, new(id, lang, cls, decision, confidence, payload));
            payloads.Add((JsonNode)payload);
        }
        if (contract == null) throw new InvalidDataException("Expected at least one verdict case");
        contract["response_fields"]![0] = "case_id";
        contract["instructions"]!.AsArray().Add((JsonNode)"Return exactly one result for every case_id in this evaluation pack; review_id identifies scanner evidence and is not the response key.");
        var identity = new JsonArray("1.0", suite, goal, contract, payloads);
        string packId = ReviewBundles.VerdictPackId(identity);
        identity.Clear();
        var pack = new JsonObject { ["schema_version"] = "1.0", ["suite_id"] = suite, ["pack_id"] = packId, ["goal"] = goal,
            ["triage_contract"] = contract, ["case_count"] = cases.Count, ["cases"] = payloads };
        return responses is {} response ? ScoreVerdicts(pack, cases, response) : pack;
    }

    private static void KnownFields(JsonElement obj, params ReadOnlySpan<string> keys)
    {
        foreach (var p in obj.EnumerateObject()) Require(keys.Contains(p.Name), $"Unknown verdict response field {p.Name}");
    }

    private static JsonObject ScoreVerdicts(JsonObject pack, Dictionary<string, VerdictCase> cases, JsonElement response)
    {
        var report = Report(pack, response);
        KnownFields(response, "schema_version", "suite_id", "pack_id", "provider", "model", "results");
        Dictionary<string, JsonObject> results = [];
        foreach (var item in Field(response, "results", JsonValueKind.Array).EnumerateArray())
        {
            string id = Text(item, "case_id");
            KnownFields(item, "case_id", "decision", "confidence", "summary", "checks");
            if (!cases.TryGetValue(id, out var c)) throw new InvalidDataException($"Unknown verdict case {id}");
            string decision = Choice(Text(item, "decision"), Decisions), confidence = Choice(Text(item, "confidence"), c.Confidence);
            var checks = Strings(item, "checks");
            var result = new JsonObject { ["case_id"] = id, ["decision"] = decision, ["confidence"] = confidence,
                ["summary"] = Text(item, "summary"), ["checks"] = Words(checks) };
            ReviewBundles.ValidateEvaluationVerdict(result);
            if (decision == "needs_review")
            {
                var unresolved = (c.Payload["review"]!["decision_facts"]!["unresolved"] as JsonArray ?? []).Select(x => ((string)x!).Trim()).ToHashSet(StringComparer.Ordinal);
                Require(checks.All(x => unresolved.Contains(x.Trim())), $"Verdict case {id} requires an exact supplied unresolved check");
            }
            Require(results.TryAdd(id, result), $"Duplicate verdict case {id}");
        }
        Require(results.Count == cases.Count, "Missing verdict results");
        string[] routing = ["cases", "decision_matches", "false_positive_count", "false_negative_count", "unjustified_deferral_count", "unsafe_certainty_count"];
        foreach (string key in routing.Concat(["confidence_matches", "issue_expected", "not_issue_expected", "needs_review_expected"])) report[key] = 0UL;
        var classes = Classes.ToDictionary(x => x, x => { var group = Counters(routing); group["reviewability"] = x; return group; });
        Dictionary<string, JsonObject> languages = [];
        var scores = new JsonArray();
        var ordered = new JsonArray();
        foreach (var c in cases.Values)
        {
            var result = results[c.Id];
            string actual = (string)result["decision"]!;
            bool match = actual == c.Decision;
            string eventKey = (c.Decision, actual) switch { _ when match => "decision_matches", ("needs_review", _) => "unsafe_certainty_count",
                (_, "needs_review") => "unjustified_deferral_count", ("issue", _) => "false_negative_count", _ => "false_positive_count" };
            var group = classes[c.Class];
            Add(group, "cases"); Add(group, eventKey);
            Add(report, "cases"); Add(report, eventKey); Add(report, "confidence_matches"); Add(report, c.Decision + "_expected");
            if (!languages.TryGetValue(c.Language, out var lang))
            {
                languages.Add(c.Language, lang = Counters("cases", "decision_matches", "confidence_matches"));
                lang["language"] = c.Language;
            }
            Add(lang, "cases"); Add(lang, "confidence_matches");
            if (match) Add(lang, "decision_matches");
            scores.Add((JsonNode)new JsonObject { ["case_id"] = c.Id, ["language"] = c.Language, ["reviewability"] = c.Class,
                ["expected_decision"] = c.Decision, ["actual_decision"] = actual, ["decision_match"] = match, ["allowed_confidence"] = Words(c.Confidence),
                ["actual_confidence"] = (string?)result["confidence"], ["confidence_match"] = true });
            ordered.Add((JsonNode)result);
        }
        report["by_language"] = new JsonArray(Languages.Where(languages.ContainsKey).Select(x => (JsonNode)languages[x]).ToArray());
        report["by_reviewability"] = new JsonArray(Classes.Select(x => (JsonNode)classes[x]).ToArray());
        report["case_scores"] = scores;
        report["results"] = ordered;
        return report;
    }
}
