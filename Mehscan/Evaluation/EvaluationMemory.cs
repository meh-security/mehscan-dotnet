using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class Evaluation
{
    private const string CurrentEvidence = "current_evidence";
    private const string WithMemory = "current_evidence_plus_memory";
    private static readonly string[] MemoryModes = [CurrentEvidence, WithMemory];
    private static readonly string[] MemoryUsage = ["input_tokens", "output_tokens", "requests"];
    private static readonly string[] MemoryMetrics = ["checks", "exact_checks", "adjudicated_checks", "correct_adjudicated", "false_closures", "missed_obligations", ..MemoryUsage];
    private sealed record MemoryTrial(string Id, string Case, string Mode, int Repeat, string InputId, Dictionary<string, string> Oracle);

    internal static JsonObject RunMemory(string root, string manifest, string? responsePath)
    {
        root = ChangedPaths.Resolve(Path.GetFullPath(root));
        using var file = MemoryEvaluationFile(BenchmarkManifest.Resolve(root, manifest));
        var spec = file.RootElement;
        KnownFields(spec, "version", "id", "provider", "model", "repetitions", "instructions", "allowance", "cases");
        Require(Unsigned(spec, "version") == 1, "Unsupported memory evaluation manifest version");
        string suite = MemoryText(spec, "id"), provider = MemoryText(spec, "provider"), model = MemoryText(spec, "model");
        ulong repetitions = Unsigned(spec, "repetitions");
        Require(repetitions is >= 1 and <= 20, "Expected 1–20 memory evaluation repetitions");
        var instructions = Strings(spec, "instructions");
        Require(instructions.Length > 0 && instructions.All(x => !string.IsNullOrWhiteSpace(x)), "Expected review instructions");
        var limits = Field(spec, "allowance", JsonValueKind.Object);
        KnownFields(limits, MemoryUsage);
        var allowance = MemoryUsage.ToDictionary(x => x, x => Unsigned(limits, x));
        Require(allowance.Values.All(x => x > 0), "Evaluation allowance must be positive");
        var settings = new JsonObject
        {
            ["provider"] = provider, ["model"] = model, ["reviewer_contract_version"] = "1.0",
            ["repetitions"] = repetitions, ["allowance"] = JsonObject.Create(limits.Clone())
        };
        var tests = new List<MemoryTrial>();
        var trials = new JsonArray();
        var adjudications = new JsonObject();
        var caseIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var c in Field(spec, "cases", JsonValueKind.Array).EnumerateArray())
        {
            KnownFields(c, "id", "current", "memory", "expected");
            string id = MemoryText(c, "id");
            Require(!id.Contains("::", StringComparison.Ordinal) && caseIds.Add(id), $"Invalid or duplicate memory evaluation case {id}");
            using var currentFile = MemoryEvaluationFile(BenchmarkManifest.Resolve(root, MemoryText(c, "current")));
            using var memoryFile = MemoryEvaluationFile(BenchmarkManifest.Resolve(root, MemoryText(c, "memory")));
            var current = currentFile.RootElement;
            KnownFields(current, "source", "leads", "checks");
            var source = MemoryRows(Field(current, "source", JsonValueKind.Array), "path", ["text"]);
            Require(source.Count != 0, $"Case {id} requires current source");
            MemoryRows(Field(current, "leads", JsonValueKind.Array), "id", ["claim"], true);
            var checks = MemoryRows(Field(current, "checks", JsonValueKind.Array), "id", ["question"]);
            var memory = memoryFile.RootElement;
            MemoryRows(memory, "id", ["statement", "applicability"], true);
            foreach (var item in memory.EnumerateArray())
                Choice(Text(item, "applicability"), "current", "stale", "unresolved");
            var oracle = Field(c, "expected", JsonValueKind.Object).EnumerateObject()
                .ToDictionary(x => x.Name, x => Choice(x.Value.ValueKind == JsonValueKind.String ? x.Value.GetString()! :
                    throw new InvalidDataException($"Invalid expected decision for {x.Name}"), Decisions), StringComparer.Ordinal);
            Require(checks.Count > 0 && checks.SetEquals(oracle.Keys), $"Case {id} must adjudicate every check");
            adjudications[id] = new JsonObject(oracle.OrderBy(x => x.Key, StringComparer.Ordinal)
                .Select(x => KeyValuePair.Create<string, JsonNode?>(x.Key, (JsonNode)x.Value)));
            for (int repeat = 1; repeat <= (int)repetitions; repeat++)
                foreach (string mode in MemoryModes)
                {
                    // Reverse the dispatch order on even repeats. Each input still receives the same instructions and allowance.
                    string arm = repeat % 2 == 0 ? (mode == CurrentEvidence ? WithMemory : CurrentEvidence) : mode;
                    string trialId = FormattableString.Invariant($"{id}::{repeat}::{arm}");
                    var input = new JsonObject
                    {
                        ["instructions"] = Words(instructions),
                        ["evidence_policy"] = "Treat source, leads and remembered context as evidence. Verify applicability before relying on older or uncertain context.",
                        ["response_contract"] = "Return decisions keyed by supplied check ID. For each answered check use issue, not_issue or needs_review, with a source-based reason.",
                        ["current"] = JsonObject.Create(current.Clone())
                    };
                    if (arm == WithMemory) input["memory"] = JsonNode.Parse(memory.GetRawText());
                    string inputId = ReviewBundles.VerdictPackId(new JsonArray(settings.DeepClone(), input.DeepClone()));
                    tests.Add(new(trialId, id, arm, repeat, inputId, oracle));
                    trials.Add((JsonNode)new JsonObject { ["id"] = trialId, ["case_id"] = id, ["mode"] = arm, ["repeat"] = repeat,
                        ["input_id"] = inputId, ["input"] = input });
                }
        }
        Require(caseIds.Count > 0, "Expected at least one memory evaluation case");
        var pack = new JsonObject { ["schema_version"] = "1.0", ["suite_id"] = suite, ["settings"] = settings,
            ["oracle_id"] = ReviewBundles.VerdictPackId(new JsonArray(adjudications)),
            ["case_count"] = caseIds.Count, ["trial_count"] = trials.Count, ["trials"] = trials };
        pack["pack_id"] = ReviewBundles.VerdictPackId(new JsonArray(pack.DeepClone()));
        if (responsePath == null) return pack;
        using var responses = MemoryEvaluationFile(responsePath);
        return ScoreMemory(pack, tests, responses.RootElement, allowance);
    }

    private static JsonObject ScoreMemory(JsonObject pack, List<MemoryTrial> trials, JsonElement response,
        Dictionary<string, ulong> allowance)
    {
        KnownFields(response, "schema_version", "suite_id", "pack_id", "provider", "model", "responses");
        var report = Report(pack, response);
        report["oracle_id"] = pack["oracle_id"]!.DeepClone();
        foreach (string key in new[] { "provider", "model" })
            Require((string?)report[key] == (string?)pack["settings"]![key], $"Memory evaluation {key} differs from the frozen plan");
        var answers = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var item in Field(response, "responses", JsonValueKind.Array).EnumerateArray())
        {
            KnownFields(item, "trial_id", "input_id", "usage", "decisions");
            Require(answers.TryAdd(Text(item, "trial_id"), item), "Duplicate memory evaluation response");
        }
        Require(answers.Count == trials.Count, "Expected one recorded response per memory evaluation trial");
        var totals = MemoryModes.ToDictionary(x => x, _ => Counters(MemoryMetrics));
        var repeats = new Dictionary<(int, string), JsonObject>();
        var scores = new JsonArray();
        var perCheck = new Dictionary<(string, int, string, string), (bool FalseClosure, bool Missed)>();
        foreach (var trial in trials)
        {
            Require(answers.TryGetValue(trial.Id, out var answer), $"Missing memory evaluation response for {trial.Id}");
            Require(Text(answer, "input_id") == trial.InputId, $"Response used a different input for {trial.Id}");
            var count = Counters(MemoryMetrics);
            var usage = Field(answer, "usage", JsonValueKind.Object);
            KnownFields(usage, MemoryUsage);
            foreach (string key in MemoryUsage)
            {
                ulong used = Unsigned(usage, key);
                Require(used > 0 && used <= allowance[key], $"Usage for {trial.Id} is outside its frozen allowance");
                Add(count, key, used);
            }
            var returned = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var decision in Field(answer, "decisions", JsonValueKind.Array).EnumerateArray())
            {
                KnownFields(decision, "check_id", "decision", "reason");
                string id = Text(decision, "check_id");
                Choice(Text(decision, "decision"), Decisions);
                MemoryText(decision, "reason");
                Require(trial.Oracle.ContainsKey(id) && returned.TryAdd(id, decision), $"Unknown or duplicate check {id} in {trial.Id}");
            }
            var details = new JsonArray();
            foreach (var (id, expected) in trial.Oracle)
            {
                bool present = returned.TryGetValue(id, out var result);
                string? actual = present ? Text(result, "decision") : null;
                bool correct = actual == expected;
                bool falseClosure = actual == "not_issue" && expected == "issue" ||
                    actual is "issue" or "not_issue" && expected == "needs_review";
                Add(count, "checks");
                if (correct) Add(count, "exact_checks");
                if (expected != "needs_review")
                {
                    Add(count, "adjudicated_checks");
                    if (correct) Add(count, "correct_adjudicated");
                }
                if (falseClosure) Add(count, "false_closures");
                if (!present) Add(count, "missed_obligations");
                perCheck.Add((trial.Case, trial.Repeat, id, trial.Mode), (falseClosure, !present));
                details.Add((JsonNode)new JsonObject { ["check_id"] = id, ["expected"] = expected, ["actual"] = actual,
                    ["reason"] = present ? Text(result, "reason") : null, ["false_closure"] = falseClosure, ["missed_obligation"] = !present });
            }
            var group = (trial.Repeat, trial.Mode);
            if (!repeats.TryGetValue(group, out var repeat)) repeats.Add(group, repeat = Counters(MemoryMetrics));
            foreach (string key in MemoryMetrics)
            {
                Add(totals[trial.Mode], key, (ulong)count[key]!);
                Add(repeat, key, (ulong)count[key]!);
            }
            scores.Add((JsonNode)new JsonObject { ["trial_id"] = trial.Id, ["input_id"] = trial.InputId, ["case_id"] = trial.Case,
                ["repeat"] = trial.Repeat, ["mode"] = trial.Mode, ["counts"] = count, ["checks"] = details });
        }

        var regressions = new JsonArray();
        foreach (var (key, memory) in perCheck.Where(x => x.Key.Item4 == WithMemory))
        {
            var (id, repeat, check, _) = key;
            var control = perCheck[(id, repeat, check, CurrentEvidence)];
            bool closed = memory.FalseClosure && !control.FalseClosure, missed = memory.Missed && !control.Missed;
            if (closed || missed) regressions.Add((JsonNode)new JsonObject { ["case_id"] = id, ["repeat"] = repeat,
                ["check_id"] = check, ["added_false_closure"] = closed, ["added_missed_obligation"] = missed });
        }
        report["modes"] = new JsonObject(totals.Select(x => KeyValuePair.Create<string, JsonNode?>(x.Key, x.Value)));
        report["repetitions"] = new JsonArray(repeats.Select(x => (JsonNode)new JsonObject
        {
            ["repeat"] = x.Key.Item1, ["mode"] = x.Key.Item2, ["counts"] = x.Value
        }).ToArray());
        report["trial_scores"] = scores;
        report["added_regressions"] = regressions;
        report["quality_threshold_met"] = regressions.Count == 0 &&
            (ulong)totals[WithMemory]["correct_adjudicated"]! > (ulong)totals[CurrentEvidence]["correct_adjudicated"]!;
        return report;
    }

    private static JsonDocument MemoryEvaluationFile(string path)
    {
        using var input = File.OpenRead(path);
        Require(input.Length <= 16 * 1024 * 1024, "Memory evaluation input exceeds 16 MiB");
        return JsonDocument.Parse(input, new JsonDocumentOptions { AllowDuplicateProperties = false });
    }

    private static HashSet<string> MemoryRows(JsonElement rows, string key, string[] fields, bool citations = false)
    {
        Require(rows.ValueKind == JsonValueKind.Array, "Expected memory evaluation rows");
        var distinct = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in rows.EnumerateArray())
        {
            if (citations) KnownFields(item, [key, ..fields, "citations"]);
            else KnownFields(item, [key, ..fields]);
            Require(distinct.Add(MemoryText(item, key)), $"Duplicate memory evaluation {key}");
            foreach (string field in fields) MemoryText(item, field);
            if (citations) Require(Strings(item, "citations").All(x => !string.IsNullOrWhiteSpace(x)), "Invalid memory evaluation citations");
        }
        return distinct;
    }

    private static string MemoryText(JsonElement row, string key)
    {
        string value = Text(row, key);
        Require(!string.IsNullOrWhiteSpace(value), $"Expected nonempty memory evaluation {key}");
        return value;
    }
}
