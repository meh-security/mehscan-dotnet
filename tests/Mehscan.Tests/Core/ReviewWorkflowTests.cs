using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class ReviewWorkflowTests
{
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
        Dictionary<string, string> options = new() { ["--inventory"] = inventory, ["--review-ids"] = id };
        ReviewBundles.BuildRun(source.Root, output, 6, false, 128_000, 5, null, options, false);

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
        Dictionary<string, string> options = new() { ["--inventory"] = inventory, ["--review-ids"] = id };
        var error = Assert.Throws<InvalidDataException>(() =>
            ReviewBundles.BuildRun(source.Root, output, 6, false, 128_000, 5, null, options, false));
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
