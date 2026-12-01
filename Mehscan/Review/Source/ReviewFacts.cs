using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    public static JsonObject ReviewFacts(string directory, string sourceRoot, string? notes, string? saved, string? output, string? contract,
        string? runtime = null)
    {
        Require(new[] { notes, saved, runtime }.Count(path => path != null) == 1 && (saved != null || output != null),
            "Use --notes INPUT or --runtime INPUT with --output FILE to record, or --facts FILE to reuse");
        string root = BoundRoot(sourceRoot);
        var cache = ReadInventoryCache(directory, root, out var fingerprint);
        var summary = Read(Path.Combine(directory, "inventory.json"));
        Require(Text(summary, "source_fingerprint") == Str(cache["source_fingerprint"]) && Text(summary, "input_fingerprint") == fingerprint,
            "Inventory summary and source cache disagree");
        var known = Array(summary, "entries").SelectMany(e => Contracts(JsonObject.Create(e)!)).Select(c => c.Key).ToHashSet(StringComparer.Ordinal);
        JsonObject? runtimeBinding = null;
        JsonElement data;
        if (runtime != null)
        {
            var observations = KotlinRuntimeNotes(runtime, root, cache, summary, out runtimeBinding);
            data = JsonSerializer.SerializeToElement(observations, OutputContext.Default.JsonObject);
        }
        else data = Read(notes ?? saved!);
        if (saved != null)
            Require(Text(data, "source_fingerprint") == Str(cache["source_fingerprint"]) && Text(data, "input_fingerprint") == fingerprint,
                "Review facts have stale source or scanner inputs");
        var facts = new JsonArray();
        var files = new Dictionary<string, string[]>(StringComparer.Ordinal);
        foreach (var fact in Array(data, "facts"))
        {
            Require(fact.ValueKind == JsonValueKind.Object && fact.EnumerateObject().All(p => p.Name is "contract" or "statement" or "citations" or "remaining_checks"),
                "Invalid reviewer fact");
            string selected = Text(fact, "contract"), statement = Text(fact, "statement");
            var citations = new JsonArray();
            bool recognized = known.Contains(selected);
            foreach (var c in Array(fact, "citations"))
            {
                Require(c.ValueKind == JsonValueKind.Object && c.EnumerateObject().All(p => p.Name is "path" or "start_line" or "end_line" or "excerpt"), "Invalid citation");
                string path = Text(c, "path");
                ulong first = Number(c, "start_line"), last = Number(c, "end_line");
                Require(first > 0 && last >= first && last - first < 400, "Invalid review fact source range");
                recognized |= selected == $"source:{path}:{first}-{last}";
                string resolved = ChangedPaths.Resolve(Path.Combine(root, path));
                ChangedPaths.Relative(root, resolved);
                if (!files.TryGetValue(resolved, out var lines))
                {
                    lines = SourceLines(ChangedSnapshot.Utf8.GetString(File.ReadAllBytes(resolved)));
                    files.Add(resolved, lines);
                }
                Require(last <= (ulong)lines.Length, "Review fact range exceeds file");
                string excerpt = string.Join('\n', lines, (int)first - 1, (int)(last - first + 1));
                if (c.TryGetProperty("excerpt", out var supplied)) Require(supplied.ValueKind is JsonValueKind.String or JsonValueKind.Null, "Invalid citation excerpt");
                if (saved != null) Require(Text(c, "excerpt") == excerpt, "Review fact cited source changed");
                citations.Add((JsonNode)new JsonObject { ["path"] = path, ["start_line"] = first, ["end_line"] = last, ["excerpt"] = excerpt });
            }
            Require(recognized && !string.IsNullOrWhiteSpace(statement) && citations.Count > 0, "Review fact requires a statement, citations and a known or cited source contract");
            var checks = Strings(fact, "remaining_checks");
            if (contract == null || selected == contract)
                facts.Add((JsonNode)new JsonObject { ["contract"] = selected, ["statement"] = statement, ["citations"] = citations, ["remaining_checks"] = JsonStrings(checks) });
        }
        if (saved != null && data.TryGetProperty("runtime", out var savedRuntime)) runtimeBinding = JsonObject.Create(savedRuntime);
        var result = new JsonObject { ["source_fingerprint"] = Copy(cache["source_fingerprint"]), ["input_fingerprint"] = fingerprint,
            ["origin"] = runtimeBinding == null ? "reviewer_source_note" : "supplied_kotlin_runtime_observation",
            ["notice"] = runtimeBinding == null ? "Source binding validates reuse, not the reviewer's reasoning. Compare each caller and effect; no verdict transfers." :
                "The supplied observation is bound to the reviewed source. Confirm the collector and deployment identity before relying on it. No verdict transfers.",
            ["facts"] = facts };
        if (runtimeBinding != null) result["runtime"] = runtimeBinding;
        if (output != null)
        {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(result, OutputContext.Default.JsonObject);
            using var stream = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            stream.Write(bytes);
        }
        return result;
    }
}
