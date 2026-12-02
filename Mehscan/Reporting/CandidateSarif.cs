using System.Text.Json.Nodes;

namespace Mehscan.Reporting;

internal static class CandidateSarif
{
    private readonly record struct RuleKey(string Capability, string Cwes)
    {
        public string Label => Cwes.Length == 0 ? "security" : Cwes;
        public string Words => Capability.Replace('_', ' ');
        public string Id => $"MEHSCAN.{(Cwes.Length == 0 ? "SECURITY" : Cwes.Replace('/', '.'))}.{Capability.Replace('_', '-')}";
    }

    private static JsonObject Message(string text) => new() { ["text"] = text };

    public static JsonObject Build(JsonObject report)
    {
        var candidates = report["candidates"]!.AsArray().OfType<JsonObject>();
        static RuleKey Key(JsonObject row) => new((string)row["capability"]!,
            string.Join('/', (row["cwe_candidates"]?.AsArray() ?? []).Select(c => (string)c!)));
        var indexes = candidates.Select(Key).Distinct().OrderBy(k => FindingContract.FamilyOrder.Value[k.Capability])
            .ThenBy(k => k.Cwes, StringComparer.Ordinal).Select((k, i) => (k, i)).ToDictionary(p => p.k, p => p.i);
        var rules = new JsonArray();
        foreach (var key in indexes.Keys)
        {
            var cwes = key.Cwes.Split('/', StringSplitOptions.RemoveEmptyEntries);
            JsonObject metadata = new() { ["classification"] = "security_path", ["capability"] = key.Capability,
                ["tags"] = ScanReport.Strings(new[] { "security", "candidate" }.Concat(cwes)) };
            if (cwes.Length > 0) metadata["cweCandidates"] = ScanReport.Strings(cwes);
            rules.Add((JsonNode)new JsonObject
            {
                ["id"] = key.Id, ["name"] = $"{key.Label} {key.Words} candidate",
                ["shortDescription"] = Message($"Review bounded {key.Label} paths to {key.Words}"),
                ["fullDescription"] = Message($"Mehscan observed a deterministic bounded relationship to {key.Words}. Results from this rule are review candidates, not confirmed vulnerabilities."),
                ["properties"] = metadata
            });
        }
        var results = new JsonArray();
        foreach (var candidate in candidates)
        {
            var key = Key(candidate);
            results.Add((JsonNode)Result(candidate, key, indexes[key]));
        }
        var properties = new JsonObject { ["reportKind"] = "security_path_candidates", ["candidateReportSchemaVersion"] = "1.0",
            ["scanSchemaVersion"] = report["scan_schema_version"]!.DeepClone(), ["scanRoot"] = ".", ["evidenceCount"] = report["evidence_count"]!.DeepClone(),
            ["securityPathCount"] = results.Count, ["candidateCount"] = results.Count, ["coverage"] = report["coverage"]!.DeepClone() };
        if (report["impact_scope"] is {} scope) properties["impactScope"] = scope.DeepClone();
        var driver = new JsonObject { ["name"] = "Mehscan", ["semanticVersion"] = Scanner.EngineVersion, ["rules"] = rules };
        var run = new JsonObject { ["tool"] = new JsonObject { ["driver"] = driver }, ["columnKind"] = "unicodeCodePoints",
            ["results"] = results, ["properties"] = properties };
        return new() { ["$schema"] = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
            ["version"] = "2.1.0", ["runs"] = new JsonArray((JsonNode)run) };
    }

    private static JsonObject Result(JsonObject candidate, RuleKey key, int index)
    {
        var source = candidate["source"]!;
        var sink = candidate["sink"]!;
        var protections = candidate["protections"]?.AsArray() ?? [];
        string state = (string)candidate["state"]!;
        string reach = state switch
        {
            "direct" => "directly", "propagated" => "through bounded local propagation",
            "protected" => "with contextual protection evidence", _ => "with an unknown path state"
        };
        string text = $"Review candidate: source evidence reaches {key.Words} {reach} ({key.Label}). This is not a confirmed vulnerability.";
        if (state == "protected") text += " The protection is context for review and is not a safe verdict.";
        var primary = ClosedReport.SarifLocation(candidate["primary_location"]!, "", message: $"Sink evidence {sink["id"]}");
        var related = new JsonArray((JsonNode)ClosedReport.SarifLocation(source["location"]!, "", 1, $"Source evidence {source["id"]}"));
        foreach (var p in protections) related.Add((JsonNode)ClosedReport.SarifLocation(p!["location"]!, "", related.Count + 1, $"Contextual protection evidence {p["id"]}"));
        var steps = new JsonArray();
        foreach (var s in candidate["steps"]!.AsArray())
        {
            string kind = (string)s!["kind"]!, label = kind.Replace('_', ' ');
            var step = new JsonObject { ["stepKind"] = kind };
            if (s["evidence_id"] is {} id) step["evidenceId"] = id.DeepClone();
            if (s["symbol"] is {} symbol) { step["symbol"] = symbol.DeepClone(); label += ": " + (string)symbol!; }
            steps.Add((JsonNode)new JsonObject { ["executionOrder"] = steps.Count, ["importance"] = kind is "assignment" or "alias" ? "important" : "essential",
                ["location"] = ClosedReport.SarifLocation(s["location"]!, "", message: label), ["properties"] = step });
        }
        var properties = new JsonObject { ["classification"] = "security_path", ["candidateId"] = candidate["id"]!.DeepClone(),
            ["securityPathState"] = state, ["capability"] = key.Capability, ["sourceCapability"] = source["capability"]!.DeepClone(),
            ["pathProvenance"] = candidate["provenance"]!.DeepClone() };
        foreach (var (field, title) in new[] { ("id", "EvidenceId"), ("rule_id", "RuleId"), ("confidence", "Confidence"), ("provenance", "Provenance") })
        {
            properties["source" + title] = source[field]!.DeepClone();
            properties["sink" + title] = sink[field]!.DeepClone();
        }
        if (candidate["cwe_candidates"] is {} cwes) properties["cweCandidates"] = cwes.DeepClone();
        if (candidate["uncertainty_reasons"] is {} reasons) properties["uncertaintyReasons"] = reasons.DeepClone();
        if (protections.Count > 0)
            foreach (var (field, title) in new[] { ("id", "EvidenceIds"), ("rule_id", "RuleIds"), ("confidence", "Confidences"), ("capability", "Capabilities"), ("provenance", "Provenance") })
                properties["protection" + title] = new JsonArray(protections.Select(p => p![field]!.DeepClone()).ToArray());
        var flow = new JsonObject { ["message"] = Message("Bounded source-to-sink path"),
            ["threadFlows"] = new JsonArray((JsonNode)new JsonObject { ["locations"] = steps }) };
        return new() { ["ruleId"] = key.Id, ["ruleIndex"] = index, ["kind"] = "review", ["level"] = state is "direct" or "propagated" ? "warning" : "note",
            ["message"] = Message(text), ["locations"] = new JsonArray((JsonNode)primary), ["relatedLocations"] = related,
            ["partialFingerprints"] = new JsonObject { ["mehscanSecurityPath/v1"] = candidate["id"]!.DeepClone() },
            ["codeFlows"] = new JsonArray((JsonNode)flow), ["properties"] = properties };
    }
}
