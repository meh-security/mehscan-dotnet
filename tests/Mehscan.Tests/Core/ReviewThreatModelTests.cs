using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Mehscan.Testing;
using Microsoft.Data.Sqlite;

namespace Mehscan.Core.Tests;

public sealed class ReviewThreatModelTests
{
    [Fact]
    public void ModelIntakeRetainsSourceScopedHistoryAndRejectsConflictingRevisions()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        string modelSource = source.Write("Policy.cs", "public class Policy {}\n");
        string configuration = artifacts.Write("configuration.json", """{"grace":180}""");
        string store = Path.Combine(artifacts.Root, "memory.db");
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, "fixture/policy", null, out _);
        var captured = ReviewBundles.MemoryOperation("memory-snapshot", source.Root, inventory, store, null, null, null);
        string sourceDigest = Digest(modelSource), deploymentDigest = Digest(configuration);
        var first = JsonNode.Parse($$$"""
            {
              "schema_version": 1, "repository_key": "fixture/policy", "source_revision": "{{{(string?)captured["source_fingerprint"]}}}",
              "model_id": "download", "revision": "r1", "parent_revision": null,
              "origin": {"kind":"imported","author":"team"},
              "scope": {"description":"Links","deployment":null,"coverage_limits":[],"state":"planned","stop_reason":null},
              "flows": [{
                "id":"link","actor":"member","authority":null,"entry_point":"Policy","data":[],"trust_boundary":null,
                "protected_effect":"download","expected_control":"expiry","assumptions":[],
                "members":[{"site_id":"Policy","evidence_ids":["src"],"exception":null}],
                "disposition":"investigate","reason":"Check the cutoff.","evidence_ids":["src"],"check_ids":["check"],"reopen_when":"Policy changes."
              }],
              "checks": [{
                "id":"check","revision":"c1","parent_revision":null,"kind":"owner_requirement","question":"Does expiry apply?",
                "deployment":"staging","status":"unstarted","answer":null,"missing_fact":null,"evidence_ids":["src","conf"],"review_ids":[]
              }],
              "evidence": [
                {"id":"src","statement":"Policy type","artifact":"source","path":"Policy.cs","first_line":1,"last_line":1,"sha256":"{{{sourceDigest}}}","deployment":null},
                {"id":"conf","statement":"Grace setting","artifact":"deployment","path":"configuration.json","first_line":1,"last_line":1,"sha256":"{{{deploymentDigest}}}","deployment":"staging"}
              ]
            }
            """)!;

        JsonObject Import(string name, JsonNode model) =>
            ReviewBundles.ThreatModelOperation(source.Root, inventory, store, artifacts.Write(name, model.ToJsonString()), null, null);
        JsonObject List(string? id = null, string? revision = null, string? current = null) =>
            ReviewBundles.ThreatModelOperation(source.Root, current ?? inventory, store, null, id, revision);

        Assert.Empty(List()["models"]!.AsArray());
        Assert.True((bool)Import("first.json", first)["changed"]!);
        Assert.False((bool)Import("retry.json", first)["changed"]!);
        string project = (string)ReviewBundles.BindProject(source.Root, inventory, "review", Path.Combine(artifacts.Root, "journal"),
            store, null, "staging")["project_run"]!;
        var check = Assert.Single(ReviewBundles.ModelWork(project, "download", null, false)["checks"]!.AsArray())!;
        ReviewBundles.ModelWork(project, "download", artifacts.Write("answer.json", new JsonObject
        {
            ["schema_version"] = 1, ["model_id"] = "download", ["check_id"] = "check", ["basis_id"] = check["basis_id"]!.DeepClone(),
            ["parent_decision_id"] = null, ["author"] = "team", ["status"] = "satisfied", ["answer"] = "The cited policy establishes the cutoff."
        }.ToJsonString()), false);
        var baseline = ReviewBundles.ModelDelta(project, null);
        string baselinePath = artifacts.Write("baseline.json", baseline.ToJsonString());
        Assert.Empty(ReviewBundles.ModelDelta(project, baselinePath)["checks_to_review"]!.AsArray());
        var second = first.DeepClone();
        second["revision"] = "r2";
        second["parent_revision"] = "r1";
        second["checks"]![0]!["revision"] = "c2";
        second["checks"]![0]!["parent_revision"] = "c1";
        second["checks"]![0]!["question"] = "Does expiry apply within one minute?";

        var mismatched = second.DeepClone();
        mismatched["checks"]![0]!["deployment"] = "production";
        Assert.Throws<InvalidDataException>(() => Import("wrong.json", mismatched));
        var badEvidence = second.DeepClone();
        badEvidence["evidence"]![1]!["sha256"] = new string('0', 64);
        Assert.Throws<InvalidDataException>(() => Import("wrong-digest.json", badEvidence));
        Assert.Single(List("download")["models"]!.AsArray());
        Assert.True((bool)Import("second.json", second)["changed"]!);
        var changed = Assert.Single(ReviewBundles.ModelDelta(project, baselinePath)["checks_to_review"]!.AsArray())!;
        Assert.Equal("check", (string?)changed["check_id"]);
        Assert.Contains(changed["reasons"]!.AsArray(), r => (string?)r == "requirement_changed");
        baseline["stream"] = "altered";
        Assert.Throws<InvalidDataException>(() => ReviewBundles.ModelDelta(project, artifacts.Write("altered.json", baseline.ToJsonString())));

        var stale = second.DeepClone();
        stale["revision"] = "r3";
        Assert.Throws<InvalidDataException>(() => Import("stale.json", stale));
        Assert.Equal(2, List("download")["models"]!.AsArray().Count);
        Assert.Equal("r2", (string?)Assert.Single(List()["models"]!.AsArray())!["revision"]);
        Assert.True(JsonNode.DeepEquals(first, List("download", "r1")["model"]));

        using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = store, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        db.Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT original FROM review_threat_model_artifacts";
        Assert.Equal(File.ReadAllBytes(configuration), Assert.IsType<byte[]>(cmd.ExecuteScalar()));

        source.Write("Policy.cs", "public class Updated {}\n");
        string current = Path.Combine(artifacts.Root, "current");
        ReviewBundles.CreateInventory(source.Root, current, false, null, "fixture/policy", null, out _);
        var historical = List("download", "r1", current);
        Assert.False((bool)historical["source_matches_current_inventory"]!);
        Assert.True(JsonNode.DeepEquals(first, historical["model"]));
    }

    private static string Digest(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));
}
