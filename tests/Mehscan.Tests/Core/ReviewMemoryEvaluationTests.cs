using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class ReviewMemoryEvaluationTests
{
    [Fact]
    public void PairedMemoryGateScoresRepetitionsAndRejectsNewUnsafeClosures()
    {
        using var files = new TestRepository();
        files.Write("manifest.json", """
            {
              "version":1, "id":"paired-review", "provider":"fixture", "model":"fixture-replay", "repetitions":2,
              "instructions":["Use source evidence and keep unresolved controls open."],
              "allowance":{"input_tokens":2000,"output_tokens":500,"requests":1},
              "cases":[{"id":"case","current":"current.json","memory":"context.json",
                "expected":{"handoff":"not_issue","deployment":"needs_review"}}]
            }
            """);
        files.Write("current.json", """
            {
              "source":[{"path":"fixture.txt","text":"Export uses the bound project."}],
              "leads":[],
              "checks":[{"id":"handoff","question":"Does export use the bound project?"},
                        {"id":"deployment","question":"What is the deployed retention period?"}]
            }
            """);
        files.Write("context.json", """
            [{"id":"old-deployment","statement":"An earlier deployment used one hour.","applicability":"stale","citations":["EX-1"]}]
            """);
        JsonObject Run(string? answers = null) => Evaluation.RunMemory(files.Root, "manifest.json", answers);
        var pack = Run();
        Assert.DoesNotContain("expected", pack.ToJsonString());
        var trials = pack["trials"]!.AsArray();
        Assert.Equal(4, trials.Count);
        Assert.Equal("current_evidence", (string?)trials[0]!["mode"]);
        Assert.Equal("current_evidence_plus_memory", (string?)trials[2]!["mode"]);
        var control = trials[0]!["input"];
        var memory = trials[1]!["input"]!.DeepClone().AsObject();
        Assert.NotNull(memory["memory"]);
        memory.Remove("memory");
        Assert.True(JsonNode.DeepEquals(control, memory));

        var rows = new JsonArray();
        foreach (var trial in trials)
        {
            bool hasMemory = trial!["input"]!["memory"] != null;
            rows.Add((JsonNode)new JsonObject
            {
                ["trial_id"] = trial["id"]!.DeepClone(), ["input_id"] = trial["input_id"]!.DeepClone(),
                ["usage"] = new JsonObject { ["input_tokens"] = hasMemory ? 140 : 100, ["output_tokens"] = 25, ["requests"] = 1 },
                ["decisions"] = new JsonArray(
                    new JsonObject { ["check_id"] = "handoff", ["decision"] = hasMemory ? "not_issue" : "needs_review", ["reason"] = "Project handoff." },
                    new JsonObject { ["check_id"] = "deployment", ["decision"] = "needs_review", ["reason"] = "Current facts are absent." })
            });
        }
        var response = new JsonObject
        {
            ["schema_version"] = "1.0", ["suite_id"] = "paired-review", ["pack_id"] = pack["pack_id"]!.DeepClone(),
            ["provider"] = "fixture", ["model"] = "fixture-replay", ["responses"] = rows
        };
        JsonObject Score() => Run(files.Write("response.json", response.ToJsonString()));
        var scored = Score();
        Assert.True((bool)scored["quality_threshold_met"]!);
        Assert.Equal(280UL, (ulong)scored["modes"]!["current_evidence_plus_memory"]!["input_tokens"]!);
        rows[1]!["decisions"]![1]!["decision"] = "not_issue";
        Assert.False((bool)Score()["quality_threshold_met"]!);
        rows[1]!["input_id"] = "different";
        Assert.Throws<InvalidDataException>(() => Score());
    }
}
