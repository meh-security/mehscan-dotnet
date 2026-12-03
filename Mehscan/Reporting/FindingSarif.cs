using System.Text;
using System.Text.Json.Nodes;

namespace Mehscan.Reporting;

internal static partial class ClosedReport
{
    private static JsonObject Message(string text) => new() { ["text"] = text };
    private static JsonArray Rows(IEnumerable<JsonNode> rows) => new(rows.ToArray());
    private static JsonArray Values(IEnumerable<string> values) => new(values.Select(s => (JsonNode?)s).ToArray());
    private static string Level(JsonNode finding) => S(finding["severity"]!, "level") is "low" or "note" ? "note" : "warning";

    internal static JsonObject Sarif(JsonObject report)
    {
        var findings = Items(report, "findings");
        var rules = new JsonArray();
        var indexes = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var group in findings.GroupBy(f => S(f, "rule_id")).OrderBy(g => g.Key, ChangedSnapshot.PathOrder))
        {
            indexes.Add(group.Key, rules.Count);
            var first = group.First();
            var cwes = Strings(first, "cwes");
            var name = new StringBuilder();
            foreach (char c in group.Key)
            {
                if (char.IsAsciiLetterOrDigit(c)) name.Append(c);
                else if (name.Length > 0 && name[^1] != '_') name.Append('_');
            }
            rules.Add((JsonNode)new JsonObject
            {
                ["id"] = group.Key, ["name"] = name.ToString().TrimEnd('_'), ["shortDescription"] = Message(S(first, "title")),
                ["fullDescription"] = Message(S(first, "title")), ["defaultConfiguration"] = new JsonObject { ["level"] = Level(first) },
                ["help"] = Message((string?)first["remediation"]?["text"] ?? S(first, "title")),
                ["properties"] = new JsonObject { ["tags"] = Values(cwes.Append("security").Distinct().Order(ChangedSnapshot.PathOrder)), ["cwes"] = Values(cwes) }
            });
        }

        var scan = report["scan"]!;
        var triage = report["triage"]!;
        var work = triage["work"]!;
        var automation = scan["sarif_automation"]!;
        var summary = report["summary"]!;
        var model = report["modeled_review"];
        var namedChecks = IndependentSourceChecks(report).ToArray();
        bool complete = (bool)work["complete"]! && N(work, "completed_review_count") == N(work, "scheduled_review_count") &&
            N(work, "completed_bundle_count") == N(work, "scheduled_bundle_count") &&
            !Items(work, "missing_review_ids").Any() && !Items(work, "invalid_review_ids").Any() && !Items(work, "deferred_review_ids").Any() &&
            !namedChecks.Any(SourceCheckPending) &&
            (model == null || S(model, "state") == "finished" && !Items(model, "checks").Any(ModelCheckPending));
        var properties = new JsonObject
        {
            ["publication"] = new JsonObject { ["automation"] = automation.DeepClone(),
                ["analysis_scope"] = scan["impact_scope"] == null ? "scan_root" : "change_comparison",
                ["review_work_complete"] = complete, ["alert_disposition"] = "not_established" },
            ["reportKind"] = S(report, "report_kind"), ["findingReportSchemaVersion"] = S(report, "schema_version"),
            ["scanRoot"] = S(scan, "root"), ["jobFingerprint"] = S(scan, "job_fingerprint"),
            ["responseSchemaVersion"] = S(triage, "response_schema_version"), ["responseFingerprint"] = S(triage, "response_fingerprint"),
            ["reviewWork"] = work.DeepClone(), ["reviewed"] = N(summary, "reviewed"), ["findingCount"] = N(summary, "findings"),
            ["reviewRequiredCount"] = N(summary, "review_required"), ["dismissedCount"] = N(summary, "dismissed")
        };
        if (triage["reviewer"] is {} reviewer) properties["reviewer"] = reviewer.DeepClone();
        if (scan["impact_scope"] is {} impact) properties["impactScope"] = impact.DeepClone();
        if (scan["scope"] is {} scope) properties["scope"] = scope.DeepClone();
        if (report["quality_warnings"] is {} warnings) properties["qualityWarnings"] = warnings.DeepClone();
        if (model != null) properties["modeledReview"] = model.DeepClone();
        if (namedChecks.Length > 0) properties["namedSourceChecks"] = Rows(namedChecks.Select(c => c.DeepClone()));
        var driver = new JsonObject { ["name"] = S(report["tool"]!, "name"), ["semanticVersion"] = S(report["tool"]!, "version"), ["rules"] = rules };
        var run = new JsonObject
        {
            ["tool"] = new JsonObject { ["driver"] = driver },
            ["automationDetails"] = new JsonObject { ["id"] = S(automation, "category") + "/" + (string?)automation["run_id"] },
            ["columnKind"] = "unicodeCodePoints", ["results"] = Rows(findings.Select(f => SarifResult(f, indexes[S(f, "rule_id")]))),
            ["properties"] = properties
        };
        return new()
        {
            ["$schema"] = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
            ["version"] = "2.1.0", ["runs"] = new JsonArray((JsonNode)run)
        };
    }

    private static JsonObject SarifResult(JsonNode finding, int index)
    {
        var location = finding["primary_location"]!;
        string prefix = (string?)finding["repository_path_prefix"] ?? "";
        string id = S(finding, "id");
        var identities = Items(finding, "identities");
        var first = identities.FirstOrDefault();
        var fingerprints = new JsonObject();
        switch ((string?)first?["continuity"])
        {
            case null: fingerprints["mehscanFinding/v1"] = id; break;
            case "structural": fingerprints["mehscanFinding/v2"] = S(first!, "occurrence_key"); break;
            case "unscoped": fingerprints["mehscanUnscopedFinding/v1"] = id; break;
            default: fingerprints["mehscanSnapshotFinding/v1"] = id; break;
        }
        foreach (var identity in identities)
            if (identity["primary_location_fingerprint"] is {} hint && JsonNode.DeepEquals(hint["location"], location))
            {
                fingerprints["primaryLocationLineHash"] = S(hint, "primary_location_line_hash");
                break;
            }
        var properties = new JsonObject
        {
            ["status"] = S(finding, "status"), ["confidence"] = S(finding, "confidence"), ["category"] = S(finding, "category"),
            ["cwes"] = Values(Strings(finding, "cwes")), ["review_ids"] = finding["provenance"]!["review_ids"]!.DeepClone()
        };
        if (finding["identities"] is {} bound) properties["identities"] = bound.DeepClone();
        var result = new JsonObject
        {
            ["ruleId"] = S(finding, "rule_id"), ["ruleIndex"] = index, ["kind"] = "fail", ["level"] = Level(finding),
            ["message"] = Message(S(finding, "title") + ": " + S(finding, "description")),
            ["locations"] = new JsonArray((JsonNode)SarifLocation(location, prefix)), ["partialFingerprints"] = fingerprints, ["properties"] = properties
        };
        if (finding["related_locations"] != null)
            result["relatedLocations"] = Rows(Items(finding, "related_locations").Select((row, i) =>
                SarifLocation(row["location"]!, prefix, i + 1, S(row, "role").Replace("_", "") + " evidence")));
        var flows = Rows(Flows(finding).Select(flow =>
        {
            var steps = Items(flow, "steps").Select((step, i) =>
            {
                string kind = S(step, "kind");
                var details = new JsonObject { ["stepKind"] = kind };
                if (step["evidence_id"] is {} evidence) details["evidenceId"] = evidence.DeepClone();
                if (step["symbol"] is {} symbol) details["symbol"] = symbol.DeepClone();
                return new JsonObject
                {
                    ["location"] = SarifLocation(step["location"]!, prefix, message: kind.Replace("_", "")),
                    ["executionOrder"] = i, ["importance"] = kind is "source" or "sink" or "protection" or "ineffective_protection" ? "essential" : "important",
                    ["properties"] = details
                };
            });
            return new JsonObject { ["message"] = Message("Deterministic bounded security path"),
                ["threadFlows"] = new JsonArray((JsonNode)new JsonObject { ["locations"] = Rows(steps) }) };
        }));
        if (flows.Count > 0) result["codeFlows"] = flows;
        return result;
    }

    internal static JsonObject SarifLocation(JsonNode location, string prefix, int? id = null, string? message = null)
    {
        string path = S(location, "path");
        string uri = string.Join('/', (prefix.Length == 0 ? path : prefix + "/" + path).Replace('\\', '/').Split('/').Select(Uri.EscapeDataString));
        var start = location["start"]!;
        var end = location["end"]!;
        ulong lo = N(start, "byte_offset"), hi = N(end, "byte_offset");
        var region = new JsonObject
        {
            ["startLine"] = N(start, "line"), ["startColumn"] = N(start, "column"), ["endLine"] = N(end, "line"),
            ["endColumn"] = N(end, "column"), ["byteOffset"] = lo, ["byteLength"] = hi >= lo ? hi - lo : 0
        };
        var result = new JsonObject { ["physicalLocation"] = new JsonObject
            { ["artifactLocation"] = new JsonObject { ["uri"] = uri }, ["region"] = region } };
        if (id != null) result["id"] = id.Value;
        if (message != null) result["message"] = Message(message);
        return result;
    }
}
