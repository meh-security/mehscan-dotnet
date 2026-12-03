using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class ReviewModeledReportTests
{
    [Fact]
    public void ClosedReportUsesTheAdmittedModelAndKeepsDeferredWorkVisible()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        string config = source.Write("policy.cfg", "profile=production-v1\n");
        string attestation = artifacts.Write("runtime.txt", "Bound production policy observed.\n");
        string inventory = Path.Combine(artifacts.Root, "inventory");
        string journal = Path.Combine(artifacts.Root, "journal");
        string memory = Path.Combine(artifacts.Root, "memory.db");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, "fixture/modeled-report", null, out _);
        string project = Bind(inventory, journal);

        JsonObject Command(string command, string bound, params (string Key, string Value)[] options)
        {
            var args = options.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
            args["--project-run"] = bound;
            return ReviewBundles.StateCommand(command, args);
        }
        string Save(string name, JsonNode value) => artifacts.Write(name, value.ToJsonString());
        string Bind(string path, string state) => (string)ReviewBundles.BindProject(
            source.Root, path, "review", state, memory, null, "production")["project_run"]!;
        string Record(string label, string bound, string claim)
        {
            string work = Save(label + "-work.json", Command("state-work", bound, ("--claim", claim)));
            string bundles = Path.Combine(artifacts.Root, label + "-bundles");
            ReviewBundles.BuildRun(source.Root, bundles, 6, false, 128_000, 5, null, new(Inventory: inventory, ReviewIds: []), null);
            return (string)Command("state-record", bound, ("--claim", claim), ("--work-package", work),
                ("--run", bundles), ("--operation-key", label + "-record"))["project_run"]!;
        }
        JsonObject End(string bound, string claim, string operation) =>
            Command("state-end", bound, ("--claim", claim), ("--status", "finished"), ("--operation-key", operation));

        string valueClaim = Save("value-claim.json", Command("state-claim", project,
            ("--attempt-id", "value"), ("--expected-generation", "0"), ("--operation-key", "value-claim")));
        string plan = Save("value-plan.json", ReviewBundles.StateTemplate("state-plan-template", new() { ["--project-run"] = project }));
        Command("state-plan", project, ("--claim", valueClaim), ("--input", plan), ("--operation-key", "value-plan"));
        string valueClose = Save("value-close.json", End(Record("value", project, valueClaim), valueClaim, "value-end"));
        string claim = Save("comprehensive-claim.json", ReviewBundles.StateCommand("state-claim", new()
        {
            ["--close-receipt"] = valueClose, ["--policy"] = "comprehensive",
            ["--attempt-id"] = "comprehensive", ["--operation-key"] = "comprehensive-claim"
        }));
        string planId = (string)Command("state-work", project, ("--claim", claim))["payload"]!["plan_id"]!;
        string snapshot = (string)ReviewBundles.MemoryOperation("memory-snapshot", source.Root, inventory, memory, null, null, null)["source_fingerprint"]!;
        var model = JsonNode.Parse($$$"""
            {
              "schema_version":1, "repository_key":"fixture/modeled-report", "source_revision":"{{{snapshot}}}",
              "model_id":"policy", "revision":"m1", "parent_revision":null,
              "origin":{"kind":"comprehensive_follow_up","author":"team","run_id":"comprehensive",
                "parent_attempt_id":"value","plan_id":"{{{planId}}}","checkpoint_id":"planned"},
              "scope":{"description":"Deployed policy","deployment":"production","coverage_limits":[],"state":"planned","stop_reason":null},
              "flows":[{"id":"policy","actor":null,"authority":null,"entry_point":"policy.cfg","data":[],"trust_boundary":null,
                "protected_effect":"policy selection","expected_control":"select a deployed policy","assumptions":[],
                "members":[{"site_id":"policy.cfg","evidence_ids":["src"],"exception":null}],
                "disposition":"investigate","reason":"Verify deployment.","evidence_ids":["src"],"check_ids":["active","pending"],"reopen_when":"Profile changes."}],
              "checks":[
                {"id":"active","revision":"active-1","parent_revision":null,"kind":"owner_requirement","question":"Does the production control apply?",
                  "deployment":"production","status":"unstarted","answer":null,"missing_fact":null,"evidence_ids":["src"],"review_ids":[]},
                {"id":"pending","revision":"pending-1","parent_revision":null,"kind":"owner_requirement","question":"Was the production drill verified?",
                  "deployment":"production","status":"deferred","answer":null,"missing_fact":"A drill result for production-v1.",
                  "evidence_ids":["src"],"review_ids":[]}
              ],
              "evidence":[
                {"id":"src","statement":"Selected profile","artifact":"source","path":"policy.cfg","first_line":1,"last_line":1,"sha256":"{{{Hash(config)}}}","deployment":null},
                {"id":"deployment","statement":"Observed runtime policy","artifact":"deployment","path":"runtime.txt","first_line":1,"last_line":1,
                  "sha256":"{{{Hash(attestation)}}}","deployment":"production"}
              ]
            }
            """)!;
        void Checkpoint(string label, JsonNode input) => Command("state-model-checkpoint", project, ("--claim", claim),
            ("--input", Save(label + ".json", input)), ("--operation-key", label));
        Checkpoint("planned", model);
        model["revision"] = "m2";
        model["parent_revision"] = "m1";
        model["origin"]!["checkpoint_id"] = "closed";
        model["scope"]!["state"] = "finished";
        var resolved = model["checks"]![0]!;
        resolved["revision"] = "active-2";
        resolved["parent_revision"] = "active-1";
        resolved["status"] = "violated";
        resolved["answer"] = "The runtime policy omits the required control.";
        Assert.Throws<InvalidDataException>(() => Checkpoint("missing-deployment", model));
        resolved["evidence_ids"]!.AsArray().Add("deployment");
        model["evidence"]![1]!["withdrawn"] = true;
        Assert.Throws<InvalidDataException>(() => Checkpoint("withdrawn-deployment", model));
        model["evidence"]![1]!.AsObject().Remove("withdrawn");
        var dropped = model.DeepClone();
        dropped["checks"]!.AsArray().RemoveAt(1);
        dropped["flows"]![0]!["check_ids"]!.AsArray().RemoveAt(1);
        Assert.Throws<InvalidDataException>(() => Checkpoint("dropped-obligation", dropped));
        Checkpoint("finished", model);
        var receipt = End(Record("comprehensive", project, claim), claim, "comprehensive-end");

        source.Write("policy.cfg", "profile=production-v2\n");
        string head = Path.Combine(artifacts.Root, "head");
        ReviewBundles.CreateInventory(source.Root, head, false, null, "fixture/modeled-report", null, out _);
        var work = ReviewBundles.ModelWork(Bind(head, Path.Combine(artifacts.Root, "head-state")), "policy", null, false);
        var pending = Assert.Single(work["checks"]!.AsArray(), row => (string?)row?["check_id"] == "pending")!;
        Assert.Contains("Revalidate the scope", (string)pending["reason"]!);
        Assert.Equal("A drill result for production-v1.", (string?)pending["historical_missing_fact"]);

        var report = ReviewBundles.ClosedFindingReport(Save("close.json", receipt), true);
        var valueReport = ReviewBundles.ClosedFindingReport(valueClose, true);
        Assert.Null(valueReport["modeled_review"]);
        ClosedReport.ApplyPresentation(valueReport, null, null, null, null, null);
        Assert.True((bool)valueReport["verification_complete"]!);
        var modeled = report["modeled_review"]!;
        Assert.Equal("m2", (string?)modeled["revision"]);
        Assert.Equal(1, (int?)modeled["summary"]!["violated"]);
        Assert.Equal(1, (int?)modeled["summary"]!["deferred"]);
        Assert.NotNull(FindingContract.Read(JsonSerializer.SerializeToElement(report, OutputContext.Default.JsonObject), true)["modeled_review"]);
        Assert.Contains("A drill result for production-v1.", ClosedReport.Markdown(report));
        ClosedReport.ApplyPresentation(report, null, null, null, null, null);
        Assert.False((bool)report["verification_complete"]!);
        var sarif = ClosedReport.Sarif(report)["runs"]![0]!;
        Assert.Empty(sarif["results"]!.AsArray());
        Assert.NotNull(sarif["properties"]!["modeledReview"]);
        Assert.False((bool)sarif["properties"]!["publication"]!["review_work_complete"]!);
        Assert.False((bool)sarif["properties"]!["publication"]!["verification_complete"]!);
        var completion = Command("state-status", project)["completion"]!;
        Assert.True((bool)completion["review_work_complete"]!);
        Assert.False((bool)completion["verification_complete"]!);
        Assert.False((bool)completion["modeled_review_complete"]!);
        Assert.False((bool)completion["overall_review_work_complete"]!);
        Assert.Equal("incomplete", (string?)completion["overall_status"]);

        receipt["result"]!["threat_model"]!["revision"] = "m1";
        Assert.Throws<InvalidDataException>(() => ReviewBundles.ClosedFindingReport(Save("tampered.json", receipt), true));
    }

    private static string Hash(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));
}
