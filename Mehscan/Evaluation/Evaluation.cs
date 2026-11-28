using System.Text.Json;
using System.Text.Json.Nodes;
using YamlDotNet.RepresentationModel;

namespace Mehscan;

internal static partial class Evaluation
{
    private static readonly string[] Languages = ["c", "cpp", "csharp", "java", "kotlin", "javascript", "typescript", "tsx", "python", "php", "go", "rust", "ruby"];
    private static readonly string[] Decisions = ["issue", "not_issue", "needs_review"];
    private static readonly string[] Confidence = ["low", "medium", "high"];
    private static readonly string[] Classes = ["standard", "advanced", "external_context"];

    internal static void Run(ReadOnlySpan<string> args)
    {
        if (args.Contains("--help") || args.Contains("-h"))
        {
            Console.WriteLine("mehscan evaluate prepare|score|review-prepare|review-score [ROOT] [--manifest PATH] [--responses PATH]");
            return;
        }
        Require(!args.IsEmpty && args[0] is "prepare" or "score" or "review-prepare" or "review-score", "Expected an evaluation operation");
        bool score = args[0].EndsWith("score", StringComparison.Ordinal);
        bool review = args[0].StartsWith("review-", StringComparison.Ordinal);
        string? root = null, manifest = null, responsePath = null;
        for (int i = 1; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg is "--manifest" or "--responses")
            {
                Require(++i < args.Length, $"Expected path after {arg}");
                if (arg == "--manifest") manifest = args[i];
                else responsePath = args[i];
            }
            else
            {
                Require(root == null && !arg.StartsWith('-'), $"Unexpected evaluation argument {arg}");
                root = arg;
            }
        }
        Require(score == (responsePath != null), "Scoring requires --responses PATH and preparation accepts only a manifest");
        root = ChangedPaths.Resolve(Path.GetFullPath(root ?? "."));
        manifest ??= review ? "benchmarks/cross-language-review-verdicts.yml" : "benchmarks/v2-ai-eval.yml";
        var data = BenchmarkManifest.Load(root, manifest);
        Require(data.Count("version") == 1, "Unsupported evaluation manifest version");
        Nonempty(data, "id");
        using var responses = responsePath == null ? null : JsonDocument.Parse(File.ReadAllBytes(responsePath),
            new JsonDocumentOptions { AllowDuplicateProperties = false });
        var report = review ? Verdicts(root, data, responses?.RootElement) : Matched(root, data, responses?.RootElement);
        JsonOutput.WriteResult(report, OutputContext.Default.JsonObject, null);
    }

    private static void Require(bool valid, string detail)
    {
        if (!valid) throw new InvalidDataException(detail);
    }

    private static string Nonempty(YamlNode node, string key)
    {
        string value = node.Text(key);
        Require(!string.IsNullOrWhiteSpace(value), $"Expected nonempty {key}");
        return value;
    }

    private static string Choice(string value, params ReadOnlySpan<string> options)
    {
        Require(options.Contains(value), $"Unknown evaluation value {value}");
        return value;
    }

    private static JsonElement Field(JsonElement obj, string name, JsonValueKind kind)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(name, out var field) || field.ValueKind != kind)
            throw new InvalidDataException($"Invalid response field {name}");
        return field;
    }

    private static string Text(JsonElement obj, string name) => Field(obj, name, JsonValueKind.String).GetString()!;
    private static string[] Strings(JsonElement obj, string name, bool optional = false)
    {
        if (optional && !obj.TryGetProperty(name, out _)) return [];
        return Field(obj, name, JsonValueKind.Array).EnumerateArray().Select(x => x.ValueKind == JsonValueKind.String ? x.GetString()! :
            throw new InvalidDataException($"Expected a string in {name}")).ToArray();
    }

    private static JsonObject Report(JsonObject pack, JsonElement response)
    {
        var report = new JsonObject();
        foreach (string key in new[] { "schema_version", "suite_id", "pack_id" })
        {
            Require(Text(response, key) == (string?)pack[key], $"Evaluation response {key} does not match the pack");
            report[key] = pack[key]!.DeepClone();
        }
        report["provider"] = Text(response, "provider");
        report["model"] = Text(response, "model");
        return report;
    }

    private static IEnumerable<JsonObject> Rows(JsonNode? node) => (node as JsonArray ?? []).Select(x => x!.AsObject());
    private static JsonArray Words(IEnumerable<string> words) => new(words.Select(x => (JsonNode)x).ToArray());
    private static JsonObject Counters(params ReadOnlySpan<string> keys)
    {
        var obj = new JsonObject();
        foreach (string key in keys) obj[key] = 0UL;
        return obj;
    }

    private static void Add(JsonObject obj, string key, ulong value = 1)
    {
        ulong n = (ulong)obj[key]!;
        obj[key] = value > ulong.MaxValue - n ? ulong.MaxValue : n + value;
    }
}
