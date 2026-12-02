using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject PlanRuntime(JsonElement runtime, string policy)
    {
        ContractFields(runtime, "schema_version", "policy", "worker_protocol", "engine_version", "engine_sha256", "skill_bundle_id", "limits", "provider", "orchestration");
        string version = Text(runtime, "engine_version"), hash = Text(runtime, "engine_sha256"), skill = Text(runtime, "skill_bundle_id");
        static bool DigestText(string v) => v.Length == 64 && v.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');
        int colon = skill.IndexOf(':');
        Require(Text(runtime, "schema_version") == "1" && Text(runtime, "policy") == policy && Number(runtime, "worker_protocol") == 2 && version.Length > 0 &&
            DigestText(hash) && colon > 0 && skill[..colon] is "mehscanSkillBundle/v1" or "mehscanSkillBundle/v2" && DigestText(skill[(colon + 1)..]), "Invalid review runtime contract");
        var limits = Typed(runtime, "limits", JsonValueKind.Object);
        ContractFields(limits, "rounds", "queries", "bytes", "timeout_seconds");
        ulong rounds = Number(limits, "rounds"), queries = Number(limits, "queries"), bytes = Number(limits, "bytes"), timeout = Number(limits, "timeout_seconds");
        Require(rounds <= 10 && queries <= 100 && bytes is >= 1 and <= 8388608 && timeout is >= 1 and <= 3600, "Invalid review research limits");
        var result = new JsonObject { ["schema_version"] = "1", ["policy"] = policy, ["worker_protocol"] = 2, ["engine_version"] = version, ["engine_sha256"] = hash, ["skill_bundle_id"] = skill,
            ["limits"] = new JsonObject { ["rounds"] = rounds, ["queries"] = queries, ["bytes"] = bytes, ["timeout_seconds"] = timeout } };
        if (runtime.TryGetProperty("provider", out var provider) && provider.ValueKind != JsonValueKind.Null) result["provider"] = ProviderContract(provider);
        if (runtime.TryGetProperty("orchestration", out var tiered) && tiered.ValueKind != JsonValueKind.Null)
            result["orchestration"] = OrchestrationContract(tiered, result["provider"]?.AsObject());
        return result;
    }

    private static void ValidateLiveRuntime(JsonNode? runtime, string root, Dictionary<string,string> options)
    {
        if (runtime == null) return;
        Require(Str(runtime["engine_version"]) == Scanner.EngineVersion && Str(runtime["engine_sha256"]) == EngineDigest(), "Review runtime belongs to a different scanner build");
        string skill = options.GetValueOrDefault("--skill-root") ?? throw new InvalidDataException("Runtime-bound review requires --skill-root");
        ProjectReceipt.Outside(root, Path.GetFullPath(skill));
        string expected = Str(runtime["skill_bundle_id"])!;
        Require(expected == SkillBundleId(skill, expected.StartsWith("mehscanSkillBundle/v1:", StringComparison.Ordinal)), "Review skill differs from the plan");
        JsonObject? provider = null;
        if (options.TryGetValue("--provider-contract", out var path))
        {
            ProjectReceipt.Outside(root, Path.GetFullPath(path));
            provider = ProviderContract(Read(path));
        }
        Require(JsonNode.DeepEquals(provider, runtime["provider"]), "Provider differs from the review runtime");
    }
}
