using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class ReviewWorkflowTests
{
    [Fact]
    public void ReviewSweepSharesCatalogQuestionsAcrossMatchingReviews()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Catalog.cs", """
            using System.Data.SqlClient;
            using Microsoft.AspNetCore.Mvc;
            class Catalog : ControllerBase {
                [HttpGet] public object Read([FromQuery] string query) => new SqlCommand(query);
                [HttpGet] public object Find([FromQuery] string query) => new SqlCommand(query);
            }
            """);
        string output = Path.Combine(artifacts.Root, "run");
        var manifest = ReviewBundles.BuildRun(source.Root, output, 6, false, 128_000, 5, null, default, null);
        Assert.Equal(2, (int?)manifest["review_count"]);
        string request = Assert.Single(Directory.GetFiles(Path.Combine(output, "requests"), "*.json"));
        var sweep = ReviewBundles.View(request, null);
        var question = Assert.Single(sweep["questions"]!.AsArray())!;
        string? control = CatalogPack.Current.Read("questions.json").GetProperty("controls").GetProperty("DatabaseQuery").GetString();
        Assert.Single(question["open_questions"]!.AsArray(), item => (string?)item == control);
        var reviews = sweep["reviews"]!.AsArray();
        Assert.Equal(2, reviews.Count);
        Assert.All(reviews, review =>
        {
            Assert.Equal((string?)question["id"], (string?)review!["question_id"]);
            Assert.Null(review!["open_questions"]);
        });
    }

    [Theory]
    [InlineData(null)]
    [InlineData("staging")]
    public void ClosedManualValuePlanExtendsOnceAndKeepsItsOriginalReceipt(string? deployment)
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("first.ts", "export function first(v: string) { document.body.innerHTML = v; }");
        source.Write("second.ts", "export function second(v: string) { document.body.innerHTML = v; }");
        string inventory = Path.Combine(artifacts.Root, "inventory");
        string run = Path.Combine(artifacts.Root, "bundles");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        string project = (string)ReviewBundles.BindProject(source.Root, inventory, "main",
            Path.Combine(artifacts.Root, "journal"), Path.Combine(artifacts.Root, "memory.db"), null, deployment)["project_run"]!;
        var plan = ReviewBundles.StateTemplate("state-plan-template", new() { ["--project-run"] = project, ["--policy"] = "value" });
        var ids = plan["selected_review_ids"]!.AsArray().Select(v => (string)v!).ToArray();
        Assert.Equal(2, ids.Length);
        plan["selected_review_ids"]!.AsArray().RemoveAt(1);
        plan["deferred_review_ids"]![ids[1]] = "Deferred until Comprehensive.";
        var claim = ReviewBundles.StateCommand("state-claim", new() { ["--project-run"] = project,
            ["--attempt-id"] = "value", ["--expected-generation"] = "0", ["--operation-key"] = "claim-value" });
        string owner = artifacts.Write("value-claim.json", claim.ToJsonString());
        ReviewBundles.StateCommand("state-plan", new() { ["--project-run"] = project, ["--claim"] = owner,
            ["--input"] = artifacts.Write("plan.json", plan.ToJsonString()), ["--operation-key"] = "plan-value" });

        string Close(string claimFile, string stage, string[] selected)
        {
            var work = ReviewBundles.StateCommand("state-work", new() { ["--project-run"] = project, ["--claim"] = claimFile });
            Assert.False(work["payload"]!.AsObject().ContainsKey("runtime"));
            Assert.Equal(stage, (string?)work["payload"]!["policy"]);
            Assert.Equal(deployment, (string?)work["payload"]!["deployment"]);
            Assert.Equal(selected, work["payload"]!["planned_review_ids"]!.AsArray().Select(id => (string)id!));
            string directory = Path.Combine(run, stage);
            Directory.CreateDirectory(run);
            ReviewBundles.BuildRun(source.Root, directory, 6, false, 128_000, 5, null, new(Inventory: inventory, ReviewIds: selected), null);
            var record = ReviewBundles.StateCommand("state-record", new() { ["--project-run"] = project, ["--claim"] = claimFile,
                ["--run"] = directory, ["--allow-partial"] = "true", ["--operation-key"] = "record-" + stage });
            project = (string)record["project_run"]!;
            var close = ReviewBundles.StateCommand("state-end", new() { ["--project-run"] = project, ["--claim"] = claimFile,
                ["--status"] = "finished", ["--operation-key"] = "close-" + stage });
            Assert.Equal(deployment, (string?)close["result"]!["deployment"]);
            return artifacts.Write(stage + "-close.json", close.ToJsonString());
        }

        JsonObject Extend(string receipt, string attempt) => ReviewBundles.StateCommand("state-claim",
            new() { ["--close-receipt"] = receipt, ["--policy"] = "comprehensive", ["--attempt-id"] = attempt, ["--operation-key"] = attempt });

        string value = Close(owner, "value", [ids[0]]);
        var exported = ReviewBundles.ExportClosedMemory(value);
        Assert.Equal(deployment, (string?)exported["deployment"]);
        var deltaBaseline = ReviewBundles.NativeDeltaBaseline(value);
        Assert.Equal((string?)exported["batch"], (string?)deltaBaseline["batch"]);
        Assert.Equal(deployment, (string?)deltaBaseline["deployment"]);
        Assert.Equal(ids.Order(StringComparer.Ordinal), deltaBaseline["reviews"]!.AsArray().Select(r => (string)r!["review_id"]!));
        string deltaPath = artifacts.Write("native-delta.json", deltaBaseline.ToJsonString());
        Assert.Equal(ids.Order(StringComparer.Ordinal), ReviewBundles.NativeDelta(project, deltaPath)["reviews"]!.AsArray()
            .Select(r => (string)r!["review_id"]!));
        Assert.True(JsonNode.DeepEquals(exported,
            ReviewBundles.ExportClosedMemory(value, Path.Combine(source.Root, "."))));
        var wrongCheckout = Assert.Throws<InvalidDataException>(() => ReviewBundles.ExportClosedMemory(value, artifacts.Root));
        Assert.Equal("Publication checkout differs from the closed project", wrongCheckout.Message);
        var before = File.ReadAllBytes(value);
        var extension = Extend(value, "extend");
        Assert.True(JsonNode.DeepEquals(extension["result"], Extend(value, "extend")["result"]));
        string broader = Close(artifacts.Write("broader-claim.json", extension.ToJsonString()), "comprehensive", ids);
        Assert.Equal(before, File.ReadAllBytes(value));
        var refusal = Assert.Throws<InvalidDataException>(() => Extend(broader, "twice"));
        Assert.Equal("Comprehensive continuation requires a closed full-repository Value plan", refusal.Message);
    }

    [Fact]
    public void ReviewPaginationPreservesTotalAndStableIds()
    {
        using var repo = new TestRepository();
        repo.Write("first.ts", "export function first(text: string) { document.body.innerHTML = text; }");
        repo.Write("second.ts", "export function second(text: string) { document.body.innerHTML = text; }");

        var complete = repo.Reviews();
        var firstPage = repo.Reviews(limit: 1);
        var secondPage = repo.Reviews(limit: 1, offset: 1);
        var ids = complete["observation_reviews"]!.AsArray().Select(Id).ToArray();

        Assert.Equal(2, ids.Length);
        Assert.Equal(2, (int?)firstPage["total_reviews"]);
        Assert.Equal(2, (int?)secondPage["total_reviews"]);
        Assert.Equal(ids[0], Id(Assert.Single(firstPage["observation_reviews"]!.AsArray())));
        Assert.Equal(ids[1], Id(Assert.Single(secondPage["observation_reviews"]!.AsArray())));

        static string? Id(JsonNode? review) => (string?)review?["id"];
    }

    [Fact]
    public void SavedInventoryBuildsAReadableBundleForTheSelectedReview()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("preview.ts", "export function preview(text: string) { document.body.innerHTML = text; }");
        string inventory = Path.Combine(artifacts.Root, "inventory");
        string output = Path.Combine(artifacts.Root, "run");

        var receipt = ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var stored = JsonNode.Parse(File.ReadAllText((string)receipt["inventory"]!))!;
        string id = (string)Assert.Single(stored["entries"]!.AsArray())!["review_id"]!;
        BundleOptions options = new(Inventory: inventory, ReviewIds: [id]);
        ReviewBundles.BuildRun(source.Root, output, 6, false, 128_000, 5, null, options, null);

        string request = Assert.Single(Directory.GetFiles(Path.Combine(output, "requests"), "*.json"));
        var list = ReviewBundles.List(request);
        Assert.Equal([id], list.ReviewIds);
        Assert.Equal(1, list.ReviewCount);
        Assert.NotEmpty(ReviewBundles.View(request, id));
        Assert.Throws<InvalidDataException>(() => ReviewBundles.View(request, "review-unknown"));
    }

    [Fact]
    public void SelectedBundleRejectsSourceDriftBeforeWritingARequest()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("preview.ts", "export function preview(text: string) { document.body.innerHTML = text; }");
        string inventory = Path.Combine(artifacts.Root, "inventory");
        string output = Path.Combine(artifacts.Root, "run");
        var receipt = ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var stored = JsonNode.Parse(File.ReadAllText((string)receipt["inventory"]!))!;
        string id = (string)Assert.Single(stored["entries"]!.AsArray())!["review_id"]!;

        source.Write("preview.ts", "export function preview(text: string) { document.body.textContent = text; }");
        BundleOptions options = new(Inventory: inventory, ReviewIds: [id]);
        var error = Assert.Throws<InvalidDataException>(() =>
            ReviewBundles.BuildRun(source.Root, output, 6, false, 128_000, 5, null, options, null));
        Assert.Contains("source", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(Directory.Exists(Path.Combine(output, "requests")));
    }

    [Fact]
    public void ConcurrentQueryJournalWritesRemainCompleteJsonLines()
    {
        using var repo = new TestRepository();
        string path = Path.Combine(repo.Root, "journal.jsonl");
        Parallel.For(0, 16, number =>
        {
            var journal = new QueryJournal(path, "source", ".", new() { ["sequence"] = number.ToString(System.Globalization.CultureInfo.InvariantCulture) });
            if (number % 2 == 0) journal.Append(JsonSerializer.SerializeToElement(number), null);
            else journal.Append(null, "sample error");
        });

        var records = File.ReadLines(path).Select(line => JsonNode.Parse(line)!).ToArray();
        Assert.Equal(16, records.Length);
        Assert.Equal(16, records.Select(row => (string?)row["arguments"]?["sequence"]).Distinct().Count());
        Assert.Equal(8, records.Count(row => (string?)row["status"] == "ok" && row["output"] != null && row["error"] == null));
        Assert.Equal(8, records.Count(row => (string?)row["status"] == "error" && row["output"] == null && (string?)row["error"] == "sample error"));
    }
}
