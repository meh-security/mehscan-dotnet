using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class ReviewResponseTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TriageBindsTheResponseToTheSelectedEvidence(bool incorrectAnchor)
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("preview.ts", "export function preview(text: string) { document.body.innerHTML = text; }");
        string output = Path.Combine(artifacts.Root, "run");
        ReviewBundles.BuildRun(source.Root, output, 6, false, 128_000, 5, null, default, null);
        string requestPath = Assert.Single(Directory.GetFiles(Path.Combine(output, "requests"), "*.json"));
        var request = JsonNode.Parse(File.ReadAllText(requestPath))!;
        var review = Assert.Single(request["reviews"]!.AsArray())!;
        string? anchor = (string?)Assert.Single(review["anchor_evidence_ids"]!.AsArray());

        var result = new JsonObject
        {
            ["review_id"] = (string?)review["id"],
            ["selected_anchor_id"] = incorrectAnchor ? "ev-unrelated" : anchor,
            ["decision"] = "needs_review",
            ["confidence"] = "low",
            ["summary"] = "The excerpt shows the render operation.",
            ["diagnosis"] = null,
            ["checks"] = new JsonArray("Check which caller supplies the preview text."),
            ["investigation"] = new JsonObject
            {
                ["decisive_artifacts"] = new JsonArray(),
                ["journal_summary"] = null,
                ["citations"] = new JsonArray(),
                ["reviewer_inferences"] = new JsonArray(),
                ["reviewer_origin_leads"] = new JsonArray(),
                ["blockers"] = new JsonArray()
            }
        };
        var response = new JsonObject
        {
            ["schema_version"] = "1.3",
            ["bundle_fingerprint"] = (string?)request["bundle_fingerprint"],
            ["results"] = new JsonArray(result)
        };
        string responsePath = artifacts.Write("response.json", response.ToJsonString());

        if (incorrectAnchor)
        {
            var error = Assert.Throws<InvalidDataException>(() =>
                ReviewBundles.Triage(requestPath, responsePath, source.Root, summary: true));
            Assert.Contains("Incorrect selected anchor", error.Message);
        }
        else
        {
            var report = ReviewBundles.Triage(requestPath, responsePath, source.Root, summary: true);
            Assert.True((bool?)report["complete"]);
            Assert.Equal(1, (int?)report["needs_review_count"]);
            Assert.Equal(0, (int?)report["issue_count"]);
            Assert.Equal((string?)review["id"], (string?)Assert.Single(report["review_ids"]!.AsArray()));

            Directory.CreateDirectory(Path.Combine(output, "responses"));
            File.Copy(responsePath, Path.Combine(output, "responses", Path.GetFileName(requestPath)));
            var findings = ReviewBundles.FindingReport(output, null, source.Root, false, false, null);
            ClosedReport.ApplyPresentation(findings, null, null, null, null, null);
            Assert.False((bool)findings["verification_complete"]!);
            Assert.Contains("Verification work remains open", ClosedReport.Markdown(findings));
            var publication = ClosedReport.Sarif(findings)["runs"]![0]!["properties"]!["publication"]!;
            Assert.True((bool)publication["review_work_complete"]!);
            Assert.False((bool)publication["verification_complete"]!);
        }
    }
}
