using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class ReviewPortableCaseTests
{
    [Fact]
    public void RestoredCaseRetainsHistoryAndStartsANewGeneration()
    {
        using var original = new TestRepository();
        using var relocated = new TestRepository();
        using var artifacts = new TestRepository();
        const string source = "internal static class Labels { internal static string Name => \"ready\"; }";
        original.Write("Labels.cs", source);
        relocated.Write("Labels.cs", source);

        string Prepare(string label, TestRepository repository)
        {
            string inventory = Path.Combine(artifacts.Root, label);
            ReviewBundles.CreateInventory(repository.Root, inventory, false, null, "fixture/portable", null, out _);
            return (string)ReviewBundles.BindProject(repository.Root, inventory, "review", Path.Combine(artifacts.Root, label + "-journal"),
                Path.Combine(artifacts.Root, label + ".db"), null)["project_run"]!;
        }

        string Start(string project, string label)
        {
            var claim = ReviewBundles.StateCommand("state-claim", new() { ["--project-run"] = project, ["--attempt-id"] = label,
                ["--expected-generation"] = "0", ["--operation-key"] = "claim" });
            Assert.Equal(1UL, (ulong)claim["result"]!["generation"]!);
            string claimFile = artifacts.Write(label + "-claim.json", claim.ToJsonString());
            var plan = ReviewBundles.StateTemplate("state-plan-template", new() { ["--project-run"] = project });
            ReviewBundles.StateCommand("state-plan", new() { ["--project-run"] = project, ["--claim"] = claimFile,
                ["--input"] = artifacts.Write(label + "-plan.json", plan.ToJsonString()), ["--operation-key"] = "plan" });
            return claimFile;
        }

        void Finish(string project, string claim)
        {
            var closed = ReviewBundles.StateCommand("state-end", new() { ["--project-run"] = project, ["--claim"] = claim,
                ["--status"] = "finished", ["--operation-key"] = "close" });
            Assert.Equal("retained", (string?)closed["memory"]!["status"]);
        }

        string origin = Prepare("original", original), destination = Prepare("relocated", relocated);
        Finish(origin, Start(origin, "original"));
        string archive = Path.Combine(artifacts.Root, "case.json"), exportedAgain = Path.Combine(artifacts.Root, "repeat.json");
        var saved = ReviewBundles.PortableCase("memory-case-export", origin, archive);
        var restored = ReviewBundles.PortableCase("memory-case-restore", destination, archive);
        Assert.Equal((string?)saved["archive_id"], (string?)restored["archive_id"]);
        Assert.True((bool?)ReviewBundles.PortableCase("memory-case-restore", destination, archive)["replayed"]);
        ReviewBundles.PortableCase("memory-case-export", destination, exportedAgain);
        Assert.Equal(File.ReadAllBytes(archive), File.ReadAllBytes(exportedAgain));
        var history = ReviewBundles.PortableCase("memory-case-history", destination, null);
        var segment = Assert.Single(history["review_history"]!.AsArray());
        Assert.Equal("original", (string?)Assert.Single(segment!["attempts"]!.AsArray())!["attempt_id"]);

        string owner = Start(destination, "relocated");
        var work = ReviewBundles.StateCommand("state-work", new() { ["--project-run"] = destination, ["--claim"] = owner })["payload"]!;
        Assert.Equal((string?)saved["archive_id"], (string?)work["knowledge"]!["restored_review_history"]!["archive_id"]);
        Assert.Empty(work["expected_parents"]!.AsObject());
        Finish(destination, owner);
    }
}
