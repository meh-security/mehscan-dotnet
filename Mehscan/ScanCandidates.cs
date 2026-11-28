using System.Text.Json.Nodes;

namespace Mehscan;

internal static class ScanCandidates
{
    internal static JsonObject Project(JsonNode source, params ReadOnlySpan<string> keys)
    {
        var result = new JsonObject();
        foreach (var key in keys) if (source[key] is {} value) result[key] = value.DeepClone();
        return result;
    }

    public static JsonObject Build(JsonObject scan)
    {
        var evidence = scan["evidence"]!.AsArray().ToDictionary(e => (string)e!["id"]!, e => e!, StringComparer.Ordinal);
        var candidates = new JsonArray();
        foreach (var p in scan["security_paths"]?.AsArray() ?? [])
        {
            var path = p!;
            JsonNode Evidence(JsonNode id) => evidence.TryGetValue((string)id!, out var item) ? item :
                throw new InvalidDataException($"Security path {path["id"]} references missing evidence {id}");
            var source = Evidence(path["source_evidence_id"]!);
            var sink = Evidence(path["sink_evidence_id"]!);
            var steps = path["steps"]!.AsArray();
            var protections = (path["protection_evidence_ids"]?.AsArray() ?? []).Select(id => Evidence(id!)).ToArray();
            var protectedSteps = steps.Where(s => (string?)s!["kind"] == "protection").Select(s => (string?)s!["evidence_id"]);
            if (steps.Count == 0 || (string?)steps[0]!["kind"] != "source" || (string?)steps[^1]!["kind"] != "sink" ||
                !JsonNode.DeepEquals(steps[0]!["evidence_id"], source["id"]) || !JsonNode.DeepEquals(steps[^1]!["evidence_id"], sink["id"]) ||
                !(JsonNode.DeepEquals(steps[0]!["location"], source["location"]) || JsonNode.DeepEquals(steps[0]!["location"], source["captures"]?["controller_source"]?["location"])) ||
                !JsonNode.DeepEquals(steps[^1]!["location"], sink["location"]) || !JsonNode.DeepEquals(path["capability"], sink["capability"]) ||
                !protectedSteps.SequenceEqual(protections.Select(e => (string?)e["id"])) || ((string?)path["state"] == "protected") != (protections.Length > 0))
                throw new InvalidDataException($"Inconsistent security path {path["id"]}");
            var candidate = Project(path, "id", "capability", "cwe_candidates", "state", "steps", "uncertainty_reasons", "provenance");
            candidate["classification"] = "security_path";
            candidate["title"] = Title((string)sink["rule_id"]!, (string)path["capability"]!);
            candidate["primary_location"] = sink["location"]!.DeepClone();
            candidate["source"] = Endpoint(source);
            candidate["sink"] = Endpoint(sink);
            if (protections.Length > 0) candidate["protections"] = new JsonArray(protections.Select(e => (JsonNode)Endpoint(e)).ToArray());
            candidates.Add((JsonNode)candidate);
        }
        var report = Project(scan, "root", "coverage", "impact_scope", "diagnostics");
        report["schema_version"] = "1.0";
        report["scan_schema_version"] = scan["schema_version"]!.DeepClone();
        report["evidence_count"] = evidence.Count;
        report["security_path_count"] = candidates.Count;
        report["candidates"] = candidates;
        return report;
    }

    private static JsonObject Endpoint(JsonNode e)
    {
        var result = Project(e, "id", "rule_id", "kind", "capability", "location", "enclosing_symbol", "confidence", "provenance", "context", "symbol_resolution");
        if ((string?)e["kind"] == "source" && e["captures"]?["controller_source"]?["location"] is {} location)
        {
            result["location"] = location.DeepClone();
            if (e["captures"]?["controller_action"]?["text"] is {} symbol) result["enclosing_symbol"] = symbol.DeepClone();
        }
        return result;
    }

    private static readonly string[] Prefixes = ["javascript-", "typescript-", "csharp-", "python-", "java-", "kotlin-", "rust-", "tsx-", "go-"];
    private static string Title(string rule, string capability)
    {
        if (rule == "c-family-signed-size-memory-operation") return "Signed length used as memory-operation size";
        var prefix = Prefixes.FirstOrDefault(p => rule.StartsWith(p, StringComparison.Ordinal));
        if (prefix != null) rule = rule[prefix.Length..];
        if (rule.EndsWith("-review", StringComparison.Ordinal)) rule = rule[..^7];
        var words = rule.Split(['-', '_'], StringSplitOptions.RemoveEmptyEntries);
        string title = words.Length >= 2 ? string.Join(' ', words) : capability.Replace('_', ' ');
        return char.ToUpperInvariant(title[0]) + title[1..];
    }
}
