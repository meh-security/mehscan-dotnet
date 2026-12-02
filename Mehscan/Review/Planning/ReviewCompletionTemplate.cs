using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static readonly string[] RuntimeOptions = ["--skill-root", "--policy", "--research-rounds", "--research-queries", "--research-bytes",
        "--timeout", "--provider-contract", "--review-orchestration"];

    internal static JsonObject StateTemplate(string command, Dictionary<string, string> options)
    {
        string Need(string name) => options.GetValueOrDefault(name) ?? throw new ArgumentException($"Expected {name}");
        string policy = options.GetValueOrDefault("--policy", "value");
        Require(policy is "value" or "comprehensive", "Completion policy must be value or comprehensive");
        if (command == "state-runtime-template")
            return RuntimeTemplate(Need("--skill-root"), null, policy, options);

        string root, directory;
        if (options.TryGetValue("--project-run", out string? receipt))
        {
            Require(!options.ContainsKey("--inventory") && !options.ContainsKey("--source-root"), "--project-run supplies the inventory and source root");
            var project = ProjectReceipt.Resolve(receipt);
            root = Str(project["source_root"])!;
            directory = Str(project["inventory"])!;
        }
        else
        {
            root = BoundRoot(Need("--source-root"));
            directory = Need("--inventory");
        }
        string selection = options.GetValueOrDefault("--selection", "all");
        Require(selection is "all" or "policy", "Plan selection must be all or policy");
        JsonObject? runtime = null;
        if (options.TryGetValue("--skill-root", out string? skill))
            runtime = RuntimeTemplate(skill, root, policy, options);
        else
            Require(!RuntimeOptions.Any(k => k != "--policy" && options.ContainsKey(k)), "Runtime settings require --skill-root");

        var cache = BoundProjectInventory(root, directory, out _);
        var subjects = cache["identity_catalog"]!["subjects"]!.AsObject();
        var entries = Objects(cache["entries"]).ToDictionary(e => Str(e["review_id"])!);
        var selected = new JsonArray();
        var deferred = new JsonObject();
        var excluded = new JsonObject();
        foreach (string id in subjects.Select(s => s.Key).Order(ChangedSnapshot.PathOrder))
        {
            var entry = entries.GetValueOrDefault(id);
            if (policy == "comprehensive" && entry?["comprehensive_exclusion"] is JsonObject exclusion)
                excluded[id] = $"Conservative Comprehensive scope ({exclusion["reason"]}): {exclusion["assumption"]} Unreviewed; not a safety verdict.";
            else if (policy == "value" && selection == "policy" && entry?["value_hint"] is JsonObject hint)
            {
                string dependency = hint["depends_on"] is {} parent ? $" Dependency: {parent}." : "";
                deferred[id] = $"Initial Value priority deferral ({hint["reason"]}): {hint["assumption"]}{dependency} Unreviewed; not a safety verdict.";
            }
            else selected.Add((JsonNode)id);
        }
        var changes = Objects(cache["scan"]?["impact_scope"]?["changed_files"]).Select(f => new JsonObject {
            ["path"] = Copy(f["path"]), ["status"] = "unassessed", ["summary"] = "", ["questions"] = new JsonArray(),
            ["native_review_ids"] = new JsonArray(), ["evidence"] = new JsonArray() });
        var draft = new JsonObject { ["schema_version"] = "1", ["policy"] = policy };
        if (runtime != null) draft["runtime"] = runtime;
        draft["selected_review_ids"] = selected;
        draft["deferred_review_ids"] = deferred;
        if (excluded.Count != 0) draft["excluded_review_ids"] = excluded;
        draft["change_pass"] = MapObjects(changes);
        return draft;
    }

    private static JsonObject RuntimeTemplate(string skill, string? root, string policy, Dictionary<string, string> options)
    {
        int Limit(string option, int fallback, int min, int max)
        {
            if (!options.TryGetValue(option, out var text)) return fallback;
            if (!int.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int n) || text.StartsWith('-') || n < min || n > max)
                throw new InvalidDataException($"Research setting {option} must be between {min} and {max}");
            return n;
        }
        JsonElement? Descriptor(string option)
        {
            if (!options.TryGetValue(option, out var path)) return null;
            if (root != null) ProjectReceipt.Outside(root, Path.GetFullPath(path));
            return Read(path);
        }
        if (root != null) ProjectReceipt.Outside(root, Path.GetFullPath(skill));
        var limits = new JsonObject { ["rounds"] = Limit("--research-rounds", 5, 0, 10), ["queries"] = Limit("--research-queries", 24, 0, 100),
            ["bytes"] = Limit("--research-bytes", 524288, 1, 8 * 1024 * 1024), ["timeout_seconds"] = Limit("--timeout", 900, 1, 3600) };
        var primary = Descriptor("--provider-contract") is {} descriptor ? ProviderContract(descriptor) : null;
        var orchestration = Descriptor("--review-orchestration") is {} tiered ? OrchestrationContract(tiered, primary) : null;
        var result = new JsonObject { ["schema_version"] = "1", ["policy"] = policy, ["worker_protocol"] = 2,
            ["engine_version"] = Scanner.EngineVersion, ["engine_sha256"] = EngineDigest(), ["skill_bundle_id"] = SkillBundleId(skill), ["limits"] = limits };
        if (primary != null) result["provider"] = primary;
        if (orchestration != null) result["orchestration"] = orchestration;
        return result;
    }

    // A native publish embeds managed dependencies. Under the SDK the engine and matcher are separate assemblies.
    private static string EngineDigest()
    {
        if (!RuntimeFeature.IsDynamicCodeSupported)
            return FileSha256(Environment.ProcessPath ?? throw new IOException("Could not locate the running scanner"));
        var parts = new JsonArray();
        foreach (string file in new[] { "Mehscan.Core.dll", "AstGrep.dll", "YamlDotNet.dll", "Tomlyn.dll", "Microsoft.Data.Sqlite.dll" })
            parts.Add((JsonNode)new JsonArray((JsonNode)file, (JsonNode)FileSha256(Path.Combine(AppContext.BaseDirectory, file))));
        return Digest(WireJson(parts));
    }

    private static string FileSha256(string path)
    {
        using var file = File.OpenRead(path);
        return Convert.ToHexStringLower(SHA256.HashData(file));
    }

    private static string SkillBundleId(string skill, bool legacy = false)
    {
        string directory = BoundRoot(skill);
        var rows = new SortedDictionary<string, string>(ChangedSnapshot.PathOrder);
        var pending = new Stack<string>();
        pending.Push(directory);
        int entries = 0;
        long bytes = 0;
        while (pending.TryPop(out var parent))
        {
            foreach (var path in Directory.EnumerateFileSystemEntries(parent))
            {
                Require(++entries <= 1024, "Skill package exceeds entry limit");
                if (Path.GetFileName(path) is ".git" or "__pycache__") continue;
                var kind = ChangedPaths.Kind(path);
                if (kind == PathKind.Directory) { pending.Push(path); continue; }
                Require(kind == PathKind.File, "Trusted skill package requires regular files and directories");
                bytes += new FileInfo(path).Length;
                Require(bytes <= 8 * 1024 * 1024, "Skill package exceeds byte limit");
                string relative = Path.GetRelativePath(directory, path).Replace('\\', '/');
                if (!legacy && relative is ("scripts/install-mehscan.ps1" or "scripts/install-mehscan.py" or "scripts/install-mehscan.sh"
                    or "scripts/public-download.ps1" or "scripts/release-pins.json")) continue;
                rows.Add(relative, FileSha256(path));
            }
        }
        Require(rows.ContainsKey("SKILL.md"), "Skill package requires SKILL.md");
        var files = new JsonArray();
        foreach (var (path, hash) in rows) files.Add((JsonNode)new JsonArray((JsonNode)path, (JsonNode)hash));
        return IdentityHash(legacy ? "mehscanSkillBundle/v1" : "mehscanSkillBundle/v2", files);
    }

    private static void ContractFields(JsonElement obj, params ReadOnlySpan<string> fields)
    {
        Require(obj.ValueKind == JsonValueKind.Object, "Expected a contract object");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var field in obj.EnumerateObject())
            Require(fields.Contains(field.Name) && seen.Add(field.Name), $"Unexpected or duplicate contract field {field.Name}");
    }

    private static JsonObject ProviderContract(JsonElement obj)
    {
        ContractFields(obj, "schema_version", "provider", "executable_version", "model", "reasoning_effort");
        string provider = Text(obj, "provider"), version = Text(obj, "executable_version"), model = Text(obj, "model"), effort = Text(obj, "reasoning_effort");
        static bool Label(string s) => s.Length is > 0 and <= 128 && char.IsAsciiLetterOrDigit(s[0]) && s.All(c => char.IsAsciiLetterOrDigit(c) || "-_.:/".Contains(c));
        Require(Text(obj, "schema_version") == "1" && provider is "codex-cli" or "openai-responses" && (provider != "openai-responses" || version == "responses-v1") &&
            Label(version) && Label(model) && effort is "low" or "medium" or "high" or "xhigh" or "max" or "ultra", "Unsupported review provider contract");
        return new() { ["schema_version"] = "1", ["provider"] = provider, ["executable_version"] = version, ["model"] = model, ["reasoning_effort"] = effort };
    }

    private static JsonObject OrchestrationContract(JsonElement obj, JsonObject? primary)
    {
        ContractFields(obj, "expert", "case_limits", "run_limits", "max_reviews_per_job", "audit_percent", "audit_seed", "quality");
        Require(primary != null, "Tiered review requires a bound primary provider");
        long Bounded(JsonElement e, string key, long min, long max)
        {
            var v = Field(e, key);
            if (v.ValueKind != JsonValueKind.Number || !v.TryGetInt64(out long n) || n < min || n > max) throw new InvalidDataException($"Invalid orchestration setting {key}");
            return n;
        }
        JsonObject Budget(string key, bool run)
        {
            var budget = Field(obj, key);
            ContractFields(budget, "model_calls", "queries", "bytes", "timeout_seconds");
            return new() { ["model_calls"] = Bounded(budget, "model_calls", run ? 1 : 2, run ? 100000 : 44),
                ["queries"] = Bounded(budget, "queries", 0, run ? 1000000 : 200), ["bytes"] = Bounded(budget, "bytes", 1, run ? 8589934592L : 16777216),
                ["timeout_seconds"] = Bounded(budget, "timeout_seconds", 1, run ? 86400 : 7200) };
        }
        var expert = ProviderContract(Field(obj, "expert"));
        Require(Str(expert["model"]) != Str(primary!["model"]), "Tiered review requires two different models");
        string seed = Text(obj, "audit_seed");
        Require(Encoding.UTF8.GetByteCount(seed) is > 0 and <= 128, "Invalid orchestration audit seed");
        var contract = new JsonObject { ["expert"] = expert, ["case_limits"] = Budget("case_limits", false), ["run_limits"] = Budget("run_limits", true),
            ["max_reviews_per_job"] = Bounded(obj, "max_reviews_per_job", 1, 20), ["audit_percent"] = Bounded(obj, "audit_percent", 0, 100), ["audit_seed"] = seed };
        if (obj.TryGetProperty("quality", out var quality) && quality.ValueKind != JsonValueKind.Null)
        {
            ContractFields(quality, "adjudicate_disagreements", "final_qa");
            var a = Field(quality, "adjudicate_disagreements"); var q = Field(quality, "final_qa");
            Require(a.ValueKind is JsonValueKind.True or JsonValueKind.False && q.ValueKind is JsonValueKind.True or JsonValueKind.False, "Invalid quality policy");
            contract["quality"] = new JsonObject { ["adjudicate_disagreements"] = a.GetBoolean(), ["final_qa"] = q.GetBoolean() };
        }
        return contract;
    }
}
