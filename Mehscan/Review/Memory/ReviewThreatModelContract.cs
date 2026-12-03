using System.Text.Json;
using System.Text.Unicode;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static void ValidateThreatModel(JsonElement draft, string repository)
    {
        ModelFields(draft, "schema_version", "repository_key", "source_revision", "model_id", "revision", "parent_revision",
            "origin", "scope", "flows", "checks", "evidence");
        Require(Number(draft, "schema_version") == 1, "Unsupported threat model schema version");
        Require(ModelText(draft, "repository_key") == repository, "Threat model belongs to a different repository");
        ModelRequiredText(draft, "source_revision", "model_id", "revision");
        ModelNullableText(draft, "parent_revision");
        var origin = Typed(draft, "origin", JsonValueKind.Object);
        ModelRequiredText(origin, "author");
        string kind = ModelText(origin, "kind");
        Require(kind is "imported" or "comprehensive_follow_up", "Unknown threat model origin");
        if (kind == "comprehensive_follow_up")
        {
            ModelFields(origin, "kind", "author", "run_id", "parent_attempt_id", "plan_id", "checkpoint_id");
            ModelRequiredText(origin, "run_id", "parent_attempt_id", "plan_id", "checkpoint_id");
        }
        else ModelFields(origin, "kind", "author");
        var scope = Typed(draft, "scope", JsonValueKind.Object);
        ModelFields(scope, "description", "deployment", "coverage_limits", "state", "stop_reason");
        ModelRequiredText(scope, "description");
        string? modelDeployment = ModelNullableText(scope, "deployment");
        ModelStrings(scope, "coverage_limits");
        ModelNullableText(scope, "stop_reason");
        Require(Text(scope, "state") is "planned" or "in_progress" or "finished" or "interrupted", "Unknown threat model state");

        var evidence = ModelRows(draft, "evidence");
        foreach (var item in evidence.Values)
        {
            ModelFields(item, "id", "statement", "artifact", "path", "first_line", "last_line", "sha256", "deployment", "withdrawn");
            if (item.TryGetProperty("withdrawn", out var withdrawn))
                Require(withdrawn.ValueKind is JsonValueKind.True or JsonValueKind.False, "Invalid threat model evidence withdrawal");
            ModelRequiredText(item, "statement", "path");
            string digest = Text(item, "sha256");
            Require(digest.Length == 64 && digest.All(c => char.IsAsciiHexDigitLower(c)), "Invalid threat model evidence digest");
            ulong first = Number(item, "first_line"), last = Number(item, "last_line");
            Require(first > 0 && first <= last && last <= int.MaxValue, "Invalid threat model evidence line range");
            string artifact = Text(item, "artifact");
            string? deployment = ModelNullableText(item, "deployment");
            Require(artifact == "source" && deployment == null || artifact == "deployment" && deployment != null,
                "Invalid threat model evidence artifact or deployment");
        }

        var checks = ModelRows(draft, "checks");
        foreach (var check in checks.Values)
        {
            ModelFields(check, "id", "revision", "parent_revision", "kind", "question", "deployment", "parameters", "status",
                "answer", "missing_fact", "evidence_ids", "review_ids", "conditions", "limitations");
            ModelRequiredText(check, "revision", "question");
            ModelNullableText(check, "parent_revision");
            Require(Text(check, "kind") is "owner_requirement" or "review_question", "Unknown threat model check kind");
            string? deployment = ModelNullableText(check, "deployment");
            Require(deployment == null || modelDeployment == null || deployment == modelDeployment, "Check deployment differs from the model scope");
            var ids = ModelReferences(check, "evidence_ids", evidence);
            Require(ids.All(id => ModelNullableText(evidence[id], "deployment") is not { } named || named == (deployment ?? modelDeployment)),
                "Check references evidence for a different deployment");
            string status = Text(check, "status");
            Require(status is "unstarted" or "satisfied" or "violated" or "excluded" or "deferred", "Unknown threat model check status");
            string? answer = ModelNullableText(check, "answer");
            string? missing = ModelNullableText(check, "missing_fact");
            if (status is "satisfied" or "violated" or "excluded")
                Require(answer != null && ids.Length > 0, "A settled threat model check needs an answer and evidence");
            if (status == "deferred") Require(missing != null, "A deferred threat model check needs its missing fact");
            ModelStrings(check, "review_ids");
            foreach (string field in new[] { "conditions", "limitations" })
                if (check.TryGetProperty(field, out _)) ModelStrings(check, field);
            if (check.TryGetProperty("parameters", out var parameters))
                Require(parameters.ValueKind == JsonValueKind.Object && parameters.EnumerateObject().All(p =>
                    p.Value.ValueKind is JsonValueKind.String or JsonValueKind.True or JsonValueKind.False ||
                    p.Value.ValueKind == JsonValueKind.Number && p.Value.TryGetInt64(out _)), "Invalid threat model check parameters");
        }

        var assigned = new HashSet<string>(StringComparer.Ordinal);
        foreach (var flow in ModelRows(draft, "flows").Values)
        {
            ModelFields(flow, "id", "actor", "authority", "entry_point", "data", "trust_boundary", "protected_effect", "expected_control",
                "assumptions", "members", "disposition", "reason", "evidence_ids", "check_ids", "reopen_when");
            ModelRequiredText(flow, "entry_point", "reason", "reopen_when");
            foreach (string name in new[] { "actor", "authority", "trust_boundary", "protected_effect", "expected_control" })
                ModelNullableText(flow, name);
            ModelStrings(flow, "data");
            ModelStrings(flow, "assumptions");
            Require(Text(flow, "disposition") is "investigate" or "exclude" or "defer", "Unknown threat model flow disposition");
            ModelReferences(flow, "evidence_ids", evidence);
            var flowChecks = ModelReferences(flow, "check_ids", checks);
            Require(flowChecks.Length > 0, "Threat model flow has no checks");
            assigned.UnionWith(flowChecks);
            var members = new HashSet<string>(StringComparer.Ordinal);
            foreach (var member in Array(flow, "members"))
            {
                ModelFields(member, "site_id", "evidence_ids", "exception");
                Require(members.Add(ModelText(member, "site_id")), "Duplicate threat model flow member");
                ModelNullableText(member, "exception");
                ModelReferences(member, "evidence_ids", evidence);
            }
            Require(members.Count > 0, "Threat model flow has no members");
        }
        Require(assigned.Count == checks.Count, "Threat model has checks outside its flows");
    }

    private static Dictionary<string, byte[]> ModelArtifacts(IntakeSources sources, string input, JsonElement draft, int inputLength,
        string? evidenceDirectory = null, Func<string, byte[]?>? archivedArtifact = null)
    {
        string revision = Text(draft, "source_revision");
        Require(sources.Matches(revision), "Threat model source revision does not match the review inventory");
        string directory = evidenceDirectory ?? Path.GetDirectoryName(ChangedPaths.Resolve(Path.GetFullPath(input)))!;
        var artifacts = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var paths = new Dictionary<string, (string Digest, int Lines)>(StringComparer.Ordinal);
        int remaining = MaxIntakeBytes - inputLength;
        foreach (var item in Array(draft, "evidence"))
        {
            string path = Text(item, "path"), digest = Text(item, "sha256");
            ulong last = Number(item, "last_line");
            Require(RelativeArtifactPath(path), $"Invalid threat model evidence path '{path}'");
            if (item.TryGetProperty("withdrawn", out var withdrawn) && withdrawn.GetBoolean()) continue;
            if (Text(item, "artifact") == "source")
            {
                Require(sources.FileAt(revision, path) is {} file && file.Digest == digest && last <= (ulong)file.Lines,
                    $"Threat model source evidence does not match '{path}'");
                continue;
            }
            if (!paths.TryGetValue(path, out var proof))
            {
                byte[]? bytes = archivedArtifact?.Invoke(digest);
                if (bytes == null)
                {
                    string target = ChangedPaths.CheckedPath(directory, path);
                    Require(ChangedPaths.Kind(target) == PathKind.File, $"Threat model evidence must be a regular file: '{path}'");
                    bytes = ReadIntakeBytes(target, "Deployment evidence", remaining);
                    remaining -= bytes.Length;
                    artifacts.TryAdd(digest, bytes);
                }
                Require(Utf8.IsValid(bytes) && !bytes.Contains((byte)0), $"Threat model evidence must be UTF-8 text: '{path}'");
                proof = (Sha256(bytes), TextLines(bytes));
                paths.Add(path, proof);
            }
            Require(proof.Digest == digest && last <= (ulong)proof.Lines, $"Threat model deployment evidence does not match '{path}'");
        }
        return artifacts;
    }

    private static Dictionary<string, JsonElement> ModelRows(JsonElement model, string key)
    {
        var result = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var row in Array(model, key))
            Require(result.TryAdd(ModelText(row, "id"), row), $"Duplicate ID in threat model '{key}'");
        return result;
    }

    private static string[] ModelReferences(JsonElement row, string key, Dictionary<string, JsonElement> targets)
    {
        var ids = ModelStrings(row, key);
        Require(ids.All(targets.ContainsKey), $"Unresolved reference in threat model '{key}'");
        return ids;
    }

    private static string[] ModelStrings(JsonElement row, string key)
    {
        string[] values = Strings(row, key);
        Require(values.All(v => !string.IsNullOrWhiteSpace(v)) && values.Distinct(StringComparer.Ordinal).Count() == values.Length,
            $"Threat model '{key}' needs distinct nonempty strings");
        return values;
    }

    private static void ModelRequiredText(JsonElement row, params ReadOnlySpan<string> keys)
    {
        foreach (string key in keys) ModelText(row, key);
    }

    private static void ModelFields(JsonElement row, params ReadOnlySpan<string> keys)
    {
        Require(row.ValueKind == JsonValueKind.Object, "Expected a threat model object");
        foreach (var property in row.EnumerateObject())
            Require(keys.Contains(property.Name), $"Unknown threat model field '{property.Name}'");
    }

    private static string ModelText(JsonElement row, string key) =>
        ModelNullableText(row, key) ?? throw new InvalidDataException($"Missing threat model '{key}'");

    private static string? ModelNullableText(JsonElement row, string key)
    {
        var value = Field(row, key);
        if (value.ValueKind == JsonValueKind.Null) return null;
        Require(value.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(value.GetString()), $"Invalid threat model '{key}'");
        return value.GetString();
    }
}
