using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed record AuditClose(string Project, ulong Generation, JsonObject Parent)
    {
        internal static AuditClose ReadReceipt(string path, Dictionary<string,string> options)
        {
            Require(!new[] { "--project-run", "--expected-generation", "--retry" }.Any(options.ContainsKey), "A close receipt supplies the project and previous generation");
            string? policy = options.GetValueOrDefault("--policy");
            Require(policy == null || policy == "comprehensive", "A receipt claim supports Comprehensive scope extension");
            var receipt = Read(path);
            var (projectPath, digest, generation) = ClosedReport.ReadCloseBinding(receipt);
            var project = ProjectReceipt.Open(projectPath);
            Require(Num(project.Admitted?["generation"]) == generation && Str(project.Admitted?["findings_sha256"]) == digest, "Admitted project differs from the close receipt");
            string findings = Path.Combine(Path.GetDirectoryName(projectPath)!, "findings.json");
            ProjectReceipt.Outside(project.SourceRoot, findings);
            var report = ClosedReport.ReadReceipt((projectPath, digest, generation), true);
            Require(policy != null || Objects(report["decision_records"]).Any(), "Closed report has no admitted decisions to audit");
            return new(projectPath, generation, new() { ["sequence"] = Number(receipt, "sequence"), ["findings_sha256"] = digest });
        }
    }

    private sealed partial class LocalReviewState
    {
        internal void CheckAuditBuild(string key, ulong generation, JsonObject parent, string digest)
        {
            if (!streams.TryGetValue(key, out var stream)) return;
            var current = stream.Current;
            if (current.Generation != generation || current.ClosedAt != Num(parent["sequence"]) || current.ReportDigest != Str(parent["findings_sha256"])) return;
            if (current.Plans.LastOrDefault()?["plan"]?["runtime"] is {} runtime)
                Require(Str(runtime["engine_version"]) == "0.19.0" && Str(runtime["engine_sha256"]) == digest, "Follow-up review requires the build that closed the parent plan");
        }

        private static JsonObject? AuditPlan(StreamState stream, JsonObject cmd, string snapshot)
        {
            if (cmd["audit_parent"] is not {} parent)
            {
                Require(cmd["continuation_policy"] == null && cmd["routed_source_generation"] == null, "Audit continuation requires a close receipt");
                return null;
            }
            var prior = stream.Attempts.LastOrDefault();
            Require(prior != null && prior.ClosedAt == Number(parent, "sequence") && prior.ReportDigest == String(parent, "findings_sha256") && prior.Snapshot == snapshot,
                "Audit receipt differs from the journal close or source snapshot");
            var plan = prior!.Plans.LastOrDefault()?["plan"]?.DeepClone().AsObject() ?? throw new InvalidDataException("Closed generation lacks a completion plan");
            if (cmd["continuation_policy"] == null) return plan;

            Require(Str(cmd["continuation_policy"]) == "comprehensive" && Str(plan["policy"]) == "value" && prior.Binding["impact_scope"] == null,
                "Comprehensive continuation requires a closed full-repository Value plan");
            var runtime = plan["runtime"]?.AsObject();
            if (Num(cmd["routed_source_generation"]) is {} routed)
            {
                Require(runtime != null, "Routed Value plan has no bound runtime");
                var source = stream.Attempts.FirstOrDefault(a => a.Generation == routed);
                Require(prior.OriginGeneration > 0 && prior.OriginGeneration - 1 == routed && source != null && source.Generation < prior.Generation &&
                    source.Binding["impact_scope"] == null && JsonNode.DeepEquals(source.Binding["source_fingerprint"], prior.Binding["source_fingerprint"]) &&
                    JsonNode.DeepEquals(source.Binding["repository"], prior.Binding["repository"]), "Routed source generation differs from this review");
                var original = source!.Plans.LastOrDefault()?["plan"]?["runtime"]?.AsObject() ?? throw new InvalidDataException("Missing original routed runtime");
                var native = original.DeepClone().AsObject();
                native["provider"] = Copy(Object(native, "orchestration")["expert"]);
                native.Remove("orchestration");
                Require(JsonNode.DeepEquals(native, runtime), "Closed runtime differs from the original expert owner");
                plan["runtime"] = runtime = original.DeepClone().AsObject();
            }
            if (runtime != null) runtime["policy"] = "comprehensive";
            plan["policy"] = "comprehensive";
            var excluded = prior.Binding["comprehensive_exclusions"] as JsonObject;
            // The plan hash uses the declared field order, including optional exclusions.
            var extended = Pick(plan, "schema_version", "inventory_input_fingerprint", "policy");
            if (runtime != null) extended["runtime"] = Copy(runtime);
            extended["selected_review_ids"] = JsonStrings(Object(prior.Binding, "subjects").Select(p => p.Key).Where(id => excluded?.ContainsKey(id) != true).Order(ChangedSnapshot.PathOrder));
            extended["deferred_review_ids"] = new JsonObject();
            if (excluded != null) extended["excluded_review_ids"] = Copy(excluded);
            extended["change_pass"] = Copy(plan["change_pass"]);
            extended["native_coverage_limits"] = Copy(plan["native_coverage_limits"]);
            return extended;
        }
    }
}
