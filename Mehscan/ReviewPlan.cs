using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject PlanMap(JsonElement obj, string name, bool optional = false)
    {
        if (optional && !obj.TryGetProperty(name, out _)) return [];
        var result = new JsonObject();
        foreach (var p in Typed(obj, name, JsonValueKind.Object).EnumerateObject().OrderBy(p => p.Name, ChangedSnapshot.PathOrder))
        {
            Require(p.Value.ValueKind == JsonValueKind.String && !result.ContainsKey(p.Name), "Invalid plan ID map");
            result.Add(p.Name, p.Value.GetString());
        }
        return result;
    }

    private static JsonObject MaterializePlan(string root, JsonObject binding, JsonObject cache, JsonElement draft)
    {
        ContractFields(draft, "schema_version", "policy", "runtime", "selected_review_ids", "deferred_review_ids", "excluded_review_ids", "change_pass");
        string policy = Text(draft, "policy");
        var plan = new JsonObject { ["schema_version"] = Text(draft, "schema_version"), ["inventory_input_fingerprint"] = Copy(binding["inventory_input_fingerprint"]), ["policy"] = policy };
        if (draft.TryGetProperty("runtime", out var runtime) && runtime.ValueKind != JsonValueKind.Null) plan["runtime"] = PlanRuntime(runtime, policy);
        plan["selected_review_ids"] = JsonStrings(Strings(draft, "selected_review_ids"));
        plan["deferred_review_ids"] = PlanMap(draft, "deferred_review_ids");
        var excluded = PlanMap(draft, "excluded_review_ids", optional: true);
        if (excluded.Count != 0) plan["excluded_review_ids"] = excluded;
        var changes = new JsonArray();
        foreach (var change in Array(draft, "change_pass"))
        {
            ContractFields(change, "path", "status", "summary", "questions", "native_review_ids", "evidence");
            var artifacts = new JsonArray();
            foreach (var reference in Array(change, "evidence"))
                artifacts.Add((JsonNode)MaterializeReference(root, binding, reference));
            changes.Add((JsonNode)new JsonObject { ["path"] = Text(change, "path"), ["status"] = Text(change, "status"), ["summary"] = Text(change, "summary"),
                ["questions"] = JsonStrings(Strings(change, "questions")), ["native_review_ids"] = JsonStrings(Strings(change, "native_review_ids")), ["evidence"] = artifacts });
        }
        plan["change_pass"] = changes;
        var limits = new JsonArray();
        var coverage = Objects(cache["scan"]!["coverage"]!["files"]).ToDictionary(f => Str(f["path"])!);
        IEnumerable<string> paths = binding["impact_scope"] is {} scope ? Objects(scope["changed_files"]).Select(f => Str(f["path"])!) : coverage.Keys;
        foreach (string path in paths)
        {
            var file = coverage.GetValueOrDefault(path);
            if (Str(file?["status"]) == "scanned") continue;
            string? reason = Str(file?["reason"]) ?? (file == null ? "no native analysis for this changed path" : string.Concat(Str(file["status"])!.Split('_').Select(s => char.ToUpperInvariant(s[0]) + s[1..])));
            limits.Add((JsonNode)new JsonObject { ["path"] = path, ["reason"] = reason });
        }
        plan["native_coverage_limits"] = limits;
        ValidatePlan(binding, plan);
        return plan;
    }

    private static JsonObject MaterializeReference(string root, JsonObject binding, JsonElement reference)
    {
        ContractFields(reference, "side", "path", "start_line", "end_line");
        return ReadPlanEvidence(root, binding, new JsonObject { ["side"] = Text(reference, "side"), ["path"] = Text(reference, "path"),
            ["start_line"] = Number(reference, "start_line"), ["end_line"] = Number(reference, "end_line") });
    }

    private static void ValidateSourceReference(JsonNode source)
    {
        string path = Str(source["path"]) ?? throw new InvalidDataException("Missing change evidence path");
        Require(!path.Any(c => c is '\\' or ':' or '\0') && !path.Split('/').Any(s => s is "" or "." or ".." or ".git"), "Invalid change evidence path");
        var first = Num(source["start_line"]);
        var last = Num(source["end_line"]);
        Require(first > 0 && last >= first && last - first < 400 && last <= int.MaxValue, "Invalid source line range");
    }

    private static JsonObject ReadPlanEvidence(string root, JsonObject binding, JsonObject source)
    {
        ValidateSourceReference(source);
        string path = Str(source["path"])!, text;
        int first = (int)Num(source["start_line"])!.Value, last = (int)Num(source["end_line"])!.Value;
        var revision = default(string);
        if (Str(source["side"]) == "current")
        {
            var slice = Queries.Source(new Repository(root), path, first, last);
            text = slice.Results.Text;
            int count = Math.Max(1, text.Count(c => c == '\n') + (text.EndsWith('\n') ? 0 : 1));
            Require(!slice.Truncated && count == last - first + 1, "Change evidence range exceeds available source");
        }
        else
        {
            Require(Str(source["side"]) == "base", "Invalid change evidence side");
            var comparison = binding["impact_scope"]?["comparison"];
            revision = Str(comparison?["merge_base_commit"]) ?? Str(comparison?["base_commit"]) ?? throw new InvalidDataException("Base evidence requires a pinned Git comparison");
            string[] lines = GitChanges.BaseText(root, revision, path).Split('\n');
            int available = lines.Length > 1 && lines[^1].Length == 0 ? lines.Length - 1 : lines.Length;
            Require(last <= available, "Base evidence exceeds available source");
            text = string.Join('\n', lines[(first - 1)..last]);
        }
        Require(Encoding.UTF8.GetByteCount(text) <= 65536, "Change evidence exceeds the byte limit");
        return new() { ["artifact_id"] = ChangeEvidenceId(binding, source, revision, text), ["source"] = source, ["revision"] = revision, ["text"] = text };
    }

    private static string ChangeEvidenceId(JsonObject binding, JsonNode source, string? revision, string text) =>
        "mehscanChangeEvidence/v1:" + MemoryHash(Copy(binding["inventory_input_fingerprint"]), Copy(source), revision, text);

    private static void ValidatePlan(JsonObject binding, JsonObject plan)
    {
        string? policy = Str(plan["policy"]);
        Require(policy is "value" or "comprehensive" && Str(plan["schema_version"]) == "1" &&
            JsonNode.DeepEquals(plan["inventory_input_fingerprint"], binding["inventory_input_fingerprint"]), "Invalid plan policy or inventory binding");
        if (plan["runtime"] is {} runtime) PlanRuntime(JsonSerializer.SerializeToElement(runtime.AsObject(), OutputContext.Default.JsonObject), policy!);
        var catalog = binding["subjects"]!.AsObject();
        var selected = RequiredPlanStrings(plan, "selected_review_ids");
        var deferred = plan["deferred_review_ids"]?.AsObject() ?? throw new InvalidDataException("Missing deferred IDs");
        var excluded = plan["excluded_review_ids"]?.AsObject() ?? [];
        var expected = policy == "comprehensive" ? binding["comprehensive_exclusions"] : null;
        Require(JsonNode.DeepEquals(excluded, expected ?? new JsonObject()) && (policy != "comprehensive" || deferred.Count == 0), "Invalid plan exclusions or deferrals");
        var ids = selected.Concat(deferred.Select(p => p.Key)).Concat(excluded.Select(p => p.Key)).ToArray();
        Require(ids.Length == catalog.Count && ids.Distinct(StringComparer.Ordinal).Count() == ids.Length && ids.All(catalog.ContainsKey), "Plan must partition every review ID exactly once");
        foreach (var (_, reason) in deferred) PlanExplanation(Str(reason));
        var changed = Objects(binding["impact_scope"]?["changed_files"]).ToDictionary(f => Str(f["path"])!);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in Objects(plan["change_pass"]))
        {
            var path = Str(entry["path"])!;
            if (!seen.Add(path) || !changed.TryGetValue(path, out var file)) throw new InvalidDataException("Unknown or duplicate changed path");
            string? status = Str(entry["status"]);
            Require(status is "unassessed" or "reviewed" or "needs_review" or "deferred" or "coverage_gap", "Invalid change status");
            if (status != "unassessed") PlanExplanation(Str(entry["summary"]));
            var questions = RequiredPlanStrings(entry, "questions");
            foreach (var question in questions) PlanExplanation(question);
            Require((status != "needs_review" || questions.Length > 0) && (status != "reviewed" || questions.Length == 0), "Change status disagrees with its questions");
            var reviews = RequiredPlanStrings(entry, "native_review_ids");
            Require(reviews.Length == reviews.Distinct().Count() && reviews.All(catalog.ContainsKey), "Invalid review IDs for change");
            bool current = false, hasBase = false;
            var comparison = binding["impact_scope"]?["comparison"];
            string? pinned = Str(comparison?["merge_base_commit"]) ?? Str(comparison?["base_commit"]);
            foreach (var artifact in Objects(entry["evidence"]))
            {
                var source = artifact["source"] ?? throw new InvalidDataException("Missing change source");
                ValidateSourceReference(source);
                string? revision = Str(artifact["revision"]);
                string text = Str(artifact["text"]) ?? throw new InvalidDataException("Missing source text");
                if (Str(source["side"]) == "current")
                {
                    Require(revision == null, "Current evidence cannot name a base revision");
                    current |= Str(source["path"]) == path;
                }
                else
                {
                    Require(Str(source["side"]) == "base" && pinned != null && pinned == revision, "Mismatched base evidence");
                    hasBase |= Str(source["path"]) == (Str(file["previous_path"]) ?? path);
                }
                Require(Encoding.UTF8.GetByteCount(text) <= 65536 && Str(artifact["artifact_id"]) == ChangeEvidenceId(binding, source, revision, text), "Invalid change evidence digest or size");
            }
            if (status is "reviewed" or "needs_review")
            {
                string? change = Str(file["status"]);
                Require((change == "deleted" || current) && (hasBase || change != "deleted" && !(pinned != null && change is "modified" or "renamed")), "Assessed change requires its primary source evidence");
            }
        }
        Require(seen.Count == changed.Count, "Every changed file needs a change-pass entry");
    }

    private static string[] RequiredPlanStrings(JsonNode node, string key) => node[key] is JsonArray a ?
        a.Select(s => Str(s) ?? throw new InvalidDataException($"Invalid {key}")).ToArray() : throw new InvalidDataException($"Missing {key}");

    private static void PlanExplanation(string? text) => Require(!string.IsNullOrWhiteSpace(text) && Encoding.UTF8.GetByteCount(text) <= 4096 && !text.Contains('\0'), "Invalid plan explanation");
}
