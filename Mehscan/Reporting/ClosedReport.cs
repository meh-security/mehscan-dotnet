using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Unicode;
using System.Text.Json.Nodes;

namespace Mehscan.Reporting;

internal static partial class ClosedReport
{
    public static void Export(ReadOnlySpan<string> args)
    {
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i < args.Length; i += 2)
        {
            string key = args[i];
            if (key is not ("--close-receipt" or "--project-run" or "--format" or "--output" or "--project" or "--revision" or "--scope-label" or "--sarif-category" or "--sarif-run-id" or "--run" or "--responses" or "--source-root" or "--allow-partial" or "--reviewer" or "--include-dismissed"))
                throw new ArgumentException($"Unexpected report argument {key}");
            if (i + 1 == args.Length || args[i + 1].StartsWith('-') || !options.TryAdd(key, args[i + 1])) throw new ArgumentException($"Missing or repeated report argument {key}");
        }
        string format = options.GetValueOrDefault("--format") ?? "json";
        if (format is not ("json" or "json-sarif" or "sarif" or "markdown" or "md")) throw new ArgumentException($"Unsupported report format {format}");
        string? category = options.GetValueOrDefault("--sarif-category"), runId = options.GetValueOrDefault("--sarif-run-id");
        ValidateAutomation(category ?? "mehscan/triaged", runId);
        JsonObject report;
        if (options.TryGetValue("--close-receipt", out var receipt))
        {
            if (options.Keys.Any(key => key is "--run" or "--project-run" or "--responses" or "--allow-partial" or "--source-root" or "--reviewer" or "--include-dismissed"))
                throw new ArgumentException("Run options require --run DIR");
            report = ReadReceipt(ReadCloseBinding(receipt), format is "json" or "json-sarif");
        }
        else
        {
            string? sourceRoot = options.GetValueOrDefault("--source-root");
            string? directory = options.GetValueOrDefault("--run");
            if (options.TryGetValue("--project-run", out var projectRun))
            {
                if (sourceRoot != null || directory != null) throw new ArgumentException("--project-run supplies the source root and run directory");
                var project = ProjectReceipt.Open(projectRun);
                sourceRoot = project.SourceRoot;
                directory = project.Run;
            }
            if (directory == null) throw new ArgumentException("Expected --run DIR, --project-run FILE or --close-receipt FILE");
            report = ReviewBundles.FindingReport(directory, options.GetValueOrDefault("--responses"), sourceRoot,
                BooleanOption("--allow-partial"), BooleanOption("--include-dismissed"), options.GetValueOrDefault("--reviewer"));
        }
        bool BooleanOption(string key) => options.GetValueOrDefault(key) switch
        {
            null or "false" => false, "true" => true, _ => throw new ArgumentException($"Expected true or false for {key}")
        };
        var scan = report["scan"]!.AsObject();
        if (scan["sarif_automation"] is JsonObject recorded) ValidateAutomation(S(recorded, "category"), (string?)recorded["run_id"]);
        category ??= scan["impact_scope"] == null ? "mehscan/triaged" : "mehscan/triaged/changed";
        var automation = new JsonObject { ["category"] = category };
        if (runId != null) automation["run_id"] = runId;
        scan["sarif_automation"] = automation;
        foreach (var (key, prefix) in new[] { ("--scope-label", "Scope label: "), ("--project", "Project label: "), ("--revision", "Source revision label: ") })
            if (options.TryGetValue(key, out var label))
            {
                var scope = (JsonArray)(scan["scope"] ??= new JsonArray());
                for (int i = scope.Count - 1; i >= 0; i--)
                    if (((string)scope[i]!).StartsWith(prefix, StringComparison.Ordinal)) scope.RemoveAt(i);
                scope.Add((JsonNode)(prefix + label));
            }

        string? output = options.GetValueOrDefault("--output");
        if (format is "markdown" or "md")
        {
            string markdown = Markdown(report);
            if (output == null) Console.Write(markdown);
            else File.WriteAllText(output, markdown);
            return;
        }
        JsonObject value = format switch
        {
            "sarif" => Sarif(report),
            "json-sarif" => new JsonObject { ["report"] = report, ["sarif"] = Sarif(report) },
            _ => report
        };
        ReviewBundles.MakePortable(value);
        JsonOutput.WriteResult(value, OutputContext.Default.JsonObject, output);
    }

    internal static (string Run, string Digest, ulong Generation) ReadCloseBinding(string path)
    {
        using var stream = File.OpenRead(path);
        using var doc = JsonDocument.Parse(stream, new JsonDocumentOptions { AllowDuplicateProperties = false });
        return ReadCloseBinding(doc.RootElement);
    }

    internal static (string Run, string Digest, ulong Generation) ReadCloseBinding(JsonElement receipt)
    {
        static JsonElement Field(JsonElement obj, string key, JsonValueKind kind) =>
            obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(key, out var v) && v.ValueKind == kind ? v :
            throw new InvalidDataException($"Invalid close receipt field {key}");
        static ulong Count(JsonElement obj, string key) => Field(obj, key, JsonValueKind.Number).TryGetUInt64(out ulong n) ? n :
            throw new InvalidDataException($"Invalid close receipt count {key}");
        Count(receipt, "sequence");
        var result = Field(receipt, "result", JsonValueKind.Object);
        var admitted = Field(receipt, "admitted_report", JsonValueKind.Object);
        string run = Field(receipt, "project_run", JsonValueKind.String).GetString()!;
        if (!Path.IsPathFullyQualified(run) || Field(result, "status", JsonValueKind.String).GetString() is not ("finished" or "cancelled" or "incomplete") ||
            Count(result, "generation") != Count(admitted, "generation"))
            throw new InvalidDataException("Invalid attempt or generation in close receipt");
        if (receipt.TryGetProperty("memory", out var memory) && memory.ValueKind != JsonValueKind.Null)
        {
            Field(memory, "status", JsonValueKind.String);
            foreach (string key in new[] { "batch", "snapshot" })
                if (memory.TryGetProperty(key, out var v) && v.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
                    throw new InvalidDataException($"Invalid close receipt memory field {key}");
        }
        string digest = Field(admitted, "findings_sha256", JsonValueKind.String).GetString()!;
        return (run, digest, Count(admitted, "generation"));
    }

    internal static JsonObject ReadReceipt((string Run, string Digest, ulong Generation) binding, bool retainDecisions)
    {
        var (run, digest, _) = binding;
        byte[] bytes = File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(run) ?? run, "findings.json"));
        if (!string.Equals(Convert.ToHexStringLower(SHA256.HashData(bytes)), digest, StringComparison.Ordinal))
            throw new InvalidDataException("Findings differ from the admitted report");
        if (!Utf8.IsValid(bytes)) throw new InvalidDataException("Findings must be UTF-8 JSON");
        using var findings = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 128 });
        try { return FindingContract.Read(findings.RootElement, retainDecisions); }
        catch (InvalidOperationException e) { throw new InvalidDataException("Invalid finding report value", e); }
    }

    private static void ValidateAutomation(string category, string? id)
    {
        static bool Segment(string s) => s.Length > 0 && s is not ("." or "..") &&
            s.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');
        if (category.Length > 256 || !category.Split('/').All(Segment)) throw new ArgumentException("Invalid SARIF category");
        if (id != null && (id.Length > 128 || !Segment(id))) throw new ArgumentException("Invalid SARIF run ID");
    }

    private static string S(JsonNode node, string key) => (string)node[key]!;
    private static ulong N(JsonNode node, string key) =>
        node[key] is JsonValue value && value.TryGetValue<int>(out int count) ? checked((ulong)count) : (ulong)node[key]!;
    private static IEnumerable<JsonNode> Items(JsonNode node, string key) =>
        node[key] is JsonArray a ? a.Select(x => x!) : [];
    private static IEnumerable<string> Strings(JsonNode node, string key) => Items(node, key).Select(x => x.GetValue<string>());
    private static IEnumerable<JsonNode> Flows(JsonNode finding)
    {
        if (finding["flow"] is {} flow) yield return flow;
        foreach (var other in Items(finding, "additional_flows")) yield return other;
    }
}
