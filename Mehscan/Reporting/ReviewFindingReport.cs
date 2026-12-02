using System.Globalization;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    public static JsonObject FindingReport(string directory, string? responses, string? sourceRoot, bool partial, bool includeDismissed, string? reviewer)
    {
        return FindingReport(directory, responses, sourceRoot, partial, includeDismissed, reviewer, null);
    }

    private static JsonObject FindingReport(string directory, string? responses, string? sourceRoot, bool partial, bool includeDismissed, string? reviewer, Action<BoundRequest>? validate)
    {
        var order = ChangedSnapshot.PathOrder;
        var records = new SortedDictionary<string, List<JsonObject>>(order);
        var decisions = new JsonArray();
        List<JsonObject> dismissed = [];
        var versions = new SortedSet<string>(order);
        var run = ReadRun(directory, responses, sourceRoot, partial, Consume, out var manifest);
        List<JsonObject> pending = [], issues = [];
        List<string> warnings = [.. Words(run, "quality_warnings")];
        foreach (var group in records.Values)
        {
            var finding = MergeFindings(group);
            if (Str(finding["status"]) == "issue")
            {
                issues.Add(finding);
                if (Str(finding["severity"]!["source"]) == "unknown")
                    warnings.Add($"No reviewed diagnosis was supplied for {finding["rule_id"]} at {finding["primary_location"]!["path"]}:{finding["primary_location"]!["start"]!["line"]}; classification and severity remain unassigned.");
            }
            else pending.Add(finding);
        }
        var scan = Present(manifest, "impact_scope", "coverage", "scope");
        scan["root"] = ".";
        scan["job_fingerprint"] = Copy(run["job_fingerprint"]);
        var triage = Present(run, "response_fingerprint", "work", "family_measurements");
        triage.Insert(0, "response_schema_version", (JsonNode)(versions.Count > 0 ? string.Join('+', versions) : "1.3"));
        if (reviewer != null) triage.Add("reviewer", reviewer);
        var report = Present(manifest, "source_review_cases");
        if (decisions.Count > 0) report.Add("decision_records", decisions);
        report["schema_version"] = "1.0";
        report["report_kind"] = "triaged_findings";
        report["tool"] = new JsonObject { ["name"] = "Mehscan", ["version"] = Scanner.EngineVersion };
        report["scan"] = scan;
        report["triage"] = triage;
        report["summary"] = new JsonObject
        {
            ["reviewed"] = Copy(run["review_count"]), ["issue_decisions"] = Copy(run["issue_count"]),
            ["needs_review_decisions"] = Copy(run["needs_review_count"]), ["not_issue_decisions"] = Copy(run["not_issue_count"]),
            ["findings"] = issues.Count, ["review_required"] = pending.Count, ["dismissed"] = Copy(run["not_issue_count"])
        };
        report["findings"] = Sorted(issues);
        report["review_required"] = Sorted(pending);
        if (dismissed.Count > 0) report["dismissed"] = MapObjects(dismissed.OrderBy(r => Str(r["review_id"])!, order));
        if (run["reviewer_origin_leads"] != null) report["reviewer_origin_leads"] = Copy(run["reviewer_origin_leads"]);
        if (warnings.Count > 0) report["quality_warnings"] = JsonStrings(warnings);
        return report;

        JsonArray Sorted(List<JsonObject> rows) => MapObjects(rows.OrderBy(f => Str(f["primary_location"]!["path"])!, order)
            .ThenBy(f => Num(f["primary_location"]!["start"]!["byte_offset"])).ThenBy(f => Str(f["rule_id"])!, order));

        void Consume(BoundRequest request, JsonObject set)
        {
            validate?.Invoke(request);
            versions.Add(Str(set["schema_version"])!);
            var catalog = request.Bundle["identity_catalog"];
            foreach (var answer in Objects(set["results"]))
            {
                string id = Str(answer["review_id"])!, status = Str(answer["decision"])!;
                var review = request.Reviews[id];
                var anchor = request.Anchors[id];
                var identity = catalog?["subjects"]?[id];
                if (identity != null) decisions.Add((JsonNode)DecisionRecord(request.Bundle, review, answer, identity, catalog!));
                if (status == "not_issue")
                {
                    if (!includeDismissed) continue;
                    var row = Pick(answer, "review_id", "confidence");
                    row["description"] = Copy(answer["summary"]);
                    row["primary_location"] = Copy(anchor["location"]);
                    row["rule_id"] = Copy(anchor["rule_id"]);
                    if (identity != null) row["identity"] = Copy(identity);
                    dismissed.Add(row);
                    continue;
                }
                var item = NewFinding(review, anchor, answer);
                string key;
                if (identity != null)
                {
                    item["identities"] = new JsonArray(Copy(identity));
                    item["id"] = Copy(identity["occurrence_key"]);
                    key = Str(item["id"]) + "\0" + DebugLabel(status);
                }
                else
                {
                    var loc = item["primary_location"]!;
                    key = string.Create(CultureInfo.InvariantCulture, $"{DebugLabel(Str(item["category"])!)}\0{loc["path"]}\0{loc["start"]!["byte_offset"]}:{loc["end"]!["byte_offset"]}\0{item["rule_id"]}");
                    item["id"] = EvidenceId.Hash("finding-", key);
                }
                if (Str(catalog?["repository"]?["path_prefix"]) is { Length: > 0 } prefix) item["repository_path_prefix"] = prefix;
                if (!records.TryGetValue(key, out var group)) records.Add(key, group = []);
                group.Add(item);
            }
        }
    }

    private static JsonObject Present(JsonNode? node, params ReadOnlySpan<string> keys)
    {
        JsonObject result = [];
        foreach (string key in keys) if (node?[key] is {} value) result.Add(key, value.DeepClone());
        return result;
    }

    private static JsonObject DecisionRecord(JsonObject bundle, JsonObject review, JsonObject answer, JsonNode identity, JsonNode catalog)
    {
        var basis = new JsonArray(Copy(catalog["source_fingerprint"]), Copy(catalog["inventory_input_fingerprint"]), Copy(bundle["job_fingerprint"]),
            Copy(bundle["bundle_fingerprint"]), Copy(bundle["impact_scope"]), Copy(bundle["triage_contract"]), Copy(answer["investigation"]));
        string basisHash = IdentityHash("mehscanReviewBasis/v1", basis);
        string responseHash = IdentityHash("mehscanDecisionResponse/v1", answer);
        string decisionId = IdentityHash("mehscanDecision/v1", new JsonArray(Copy(identity["subject_key"]), Copy(catalog["repository"]), Copy(catalog["assessment_context"]),
            (JsonNode)basisHash, (JsonNode)responseHash));
        var evidence = new JsonArray();
        var flows = new JsonArray();
        if (review["candidate"] is {} candidate)
        {
            evidence.Add(Copy(candidate["source"]));
            evidence.Add(Copy(candidate["sink"]));
            foreach (var item in Objects(candidate["protections"])) evidence.Add(item.DeepClone());
            flows.Add(Copy(candidate["steps"]));
        }
        else
            foreach (var e in Objects(review["evidence"]))
                evidence.Add((JsonNode)Present(e, "id", "rule_id", "kind", "capability", "location", "enclosing_symbol", "confidence", "provenance", "context", "symbol_resolution"));
        return new()
        {
            ["decision_id"] = decisionId, ["identity"] = Copy(identity), ["repository"] = Copy(catalog["repository"]),
            ["assessment_context"] = Copy(catalog["assessment_context"]), ["basis_fingerprint"] = basisHash,
            ["source_fingerprint"] = Copy(catalog["source_fingerprint"]), ["inventory_input_fingerprint"] = Copy(catalog["inventory_input_fingerprint"]),
            ["job_fingerprint"] = Copy(bundle["job_fingerprint"]), ["bundle_fingerprint"] = Copy(bundle["bundle_fingerprint"]), ["response_fingerprint"] = responseHash,
            ["native_evidence"] = evidence, ["native_flows"] = flows, ["response"] = Copy(answer)
        };
    }

    private static JsonObject NewFinding(JsonObject review, JsonObject anchor, JsonObject answer)
    {
        var order = ChangedSnapshot.PathOrder;
        var candidate = review["candidate"];
        var item = Present(anchor, "context", "rule_id");
        item["primary_location"] = Copy(candidate?["primary_location"] ?? anchor["location"]);
        item["category"] = Copy(candidate?["capability"] ?? anchor["capability"]);
        item["status"] = Copy(answer["decision"]);
        item["confidence"] = Copy(answer["confidence"]);
        if (review["language"] != null) item["language"] = Copy(review["language"]);
        item["title"] = Copy(answer["summary"]);
        item["description"] = Copy(answer["summary"]);
        item["severity"] = new JsonObject { ["level"] = "unknown", ["source"] = "unknown" };
        if (answer["checks"] is JsonArray { Count: > 0 } checks) item["checks"] = checks.DeepClone();
        if (answer["diagnosis"] is {} diagnosis)
        {
            item["title"] = Copy(diagnosis["title"]);
            item["description"] = Str(answer["summary"]) + "\n\nImpact assessment: " + Str(diagnosis["impact"]);
            var cwes = Words(diagnosis, "cwes").Order(order).ToArray();
            if (cwes.Length > 0) item["cwes"] = JsonStrings(cwes);
            item["severity"] = new JsonObject { ["level"] = Copy(diagnosis["severity"]), ["source"] = "reviewer_assessment" };
            item["remediation"] = new JsonObject { ["text"] = Copy(diagnosis["remediation"]) };
        }
        var ids = new SortedSet<string>(order);
        List<JsonObject> related = [];
        if (candidate != null)
        {
            var start = candidate["source"]!;
            AddRelated(start);
            ids.Add(Str(start["id"])!);
            ids.Add(Str(anchor["id"])!);
            foreach (var protection in Objects(candidate["protections"])) { AddRelated(protection); ids.Add(Str(protection["id"])!); }
            foreach (var step in Objects(candidate["steps"])) if (Str(step["evidence_id"]) is {} id) ids.Add(id);
            item["flow"] = Pick(candidate, "steps");
        }
        else
        {
            var anchors = Words(review, "anchor_evidence_ids").ToHashSet(StringComparer.Ordinal);
            foreach (var e in Objects(review["evidence"]))
            {
                string id = Str(e["id"])!;
                ids.Add(id);
                if (!anchors.Contains(id)) AddRelated(e);
            }
        }
        if (related.Count > 0) item["related_locations"] = SortLocations(related);
        var provenance = new JsonObject { ["review_ids"] = new JsonArray(Copy(answer["review_id"])), ["evidence_ids"] = JsonStrings(ids) };
        if ((candidate ?? anchor)["cwe_candidates"] is JsonArray { Count: > 0 } candidates) provenance["candidate_cwes"] = candidates.DeepClone();
        item["provenance"] = provenance;
        var policies = Objects(review["facts"]).Where(f => Str(f["role"]) == "feature_gate_context")
            .Select(f => $"{f["symbol"]} at {f["location"]!["path"]}:{f["location"]!["start"]!["line"]}").Distinct().Order(order).ToArray();
        if (policies.Length > 0) item["related_feature_policies"] = JsonStrings(policies);
        return item;

        void AddRelated(JsonNode e) => related.Add(new() { ["role"] = Copy(e["kind"]), ["location"] = Copy(e["location"]), ["evidence_id"] = Copy(e["id"]), ["rule_id"] = Copy(e["rule_id"]) });
    }

    private static readonly string[] RoleOrder = ["entrypoint", "source", "sink", "guard", "sanitizer", "validation", "resource", "sensitive_operation", "security_configuration", "literal", "secret"];
    private static JsonArray SortLocations(IEnumerable<JsonObject> locations) => MapObjects(locations
        .OrderBy(l => Str(l["location"]!["path"])!, ChangedSnapshot.PathOrder).ThenBy(l => Num(l["location"]!["start"]!["byte_offset"]))
        .ThenBy(l => Num(l["location"]!["end"]!["byte_offset"])).ThenBy(l => System.Array.IndexOf(RoleOrder, Str(l["role"])))
        .DistinctBy(l => (WireJson(l["location"]!), Str(l["role"]), Str(l["evidence_id"]))).Select(l => (JsonObject)l.DeepClone()));

    private static JsonObject MergeFindings(List<JsonObject> records)
    {
        if (records.Count == 1) return records[0];
        var order = ChangedSnapshot.PathOrder;
        var selected = records.Where(r => Str(r["status"]) == "issue").ToArray();
        if (selected.Length == 0) selected = [.. records];
        var first = selected.FirstOrDefault(r => r["flow"] != null) ?? selected[0];
        var item = (JsonObject)first.DeepClone();
        Require(selected.All(r => JsonNode.DeepEquals(r["cwes"], first["cwes"]) && JsonNode.DeepEquals(r["severity"], first["severity"])),
            "Reviews of the same occurrence have conflicting classification or severity");
        item["description"] = string.Join("\n\n", selected.Select(r => Str(r["description"])!).Distinct().Order(order));
        item["confidence"] = records.Any(r => Str(r["confidence"]) == "high") ? "high" : records.Any(r => Str(r["confidence"]) == "medium") ? "medium" : "low";
        foreach (string key in new[] { "evidence_ids", "review_ids", "candidate_cwes" })
        {
            var values = records.SelectMany(r => Words(r["provenance"]!, key)).Distinct().Order(order).ToArray();
            if (values.Length > 0) item["provenance"]![key] = JsonStrings(values);
        }
        var identities = records.SelectMany(r => Objects(r["identities"])).DistinctBy(WireJson).OrderBy(r => Str(r["subject_key"])!, order).ToArray();
        if (identities.Length > 0) item["identities"] = MapObjects(identities.Select(r => (JsonObject)r.DeepClone()));
        var locations = SortLocations(records.SelectMany(r => Objects(r["related_locations"])));
        if (locations.Count > 0) item["related_locations"] = locations;
        var flows = selected.Select(r => r["flow"]).OfType<JsonObject>().DistinctBy(WireJson).OrderBy(WireJson, order).ToArray();
        if (flows.Length > 0) item["flow"] = flows[0].DeepClone();
        if (flows.Length > 1) item["additional_flows"] = MapObjects(flows.Skip(1).Select(r => (JsonObject)r.DeepClone()));
        if (Str(item["status"]) == "issue") item.Remove("checks");
        return item;
    }
}
