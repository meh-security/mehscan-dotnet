using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Mehscan.Testing;
using Microsoft.Data.Sqlite;

namespace Mehscan.Core.Tests;

public sealed class ReviewLeadStoreTests
{
    private const string Sarif = """
        {
          "version": "2.1.0",
          "runs": [{
            "tool": {"driver": {"name": "Fixture", "semanticVersion": "1.0.0"}},
            "versionControlProvenance": [{"revisionId": "declared-source"}],
            "results": [{
              "ruleId": "case",
              "message": {"text": "Check the boundary."},
              "partialFingerprints": {"fixture": "shared"},
              "locations": [{"physicalLocation": {"artifactLocation": {"uri": "Example.cs"}}}]
            }]
          }]
        }
        """;

    [Fact]
    public void SarifIntakePreservesOriginalBytesAndUsesRepositoryArtifactAndLocatorIdentity()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Example.cs", "public class Example {}");
        string inventory = Path.Combine(artifacts.Root, "first-inventory");
        string other = Path.Combine(artifacts.Root, "second-inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, "fixture/first", null, out _);
        ReviewBundles.CreateInventory(source.Root, other, false, null, "fixture/second", null, out _);
        string store = Path.Combine(artifacts.Root, "memory.db");
        string file = artifacts.Write("original.sarif", "\uFEFF" + Sarif);

        JsonObject Import(string path) => ReviewBundles.LeadOperation(source.Root, inventory, store, path, null);
        JsonObject List(string scope, string? artifact = null) => ReviewBundles.LeadOperation(source.Root, scope, store, null, artifact);
        JsonNode Lead(JsonObject report) => Assert.Single(report["leads"]!.AsArray())!;

        Assert.Empty(List(inventory)["artifacts"]!.AsArray());
        var first = Import(file);
        var retry = Import(file);
        Assert.True((bool)first["changed"]!);
        Assert.False((bool)retry["changed"]!);
        string digest = (string)first["artifact_sha256"]!;
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(file))), digest);
        Assert.Equal("/runs/0/results/0", (string?)Lead(first)["locator"]);
        int runIndex = (int)Lead(first)["run_index"]!;
        Assert.Equal("declared-source", (string?)first["runs"]![runIndex]!["version_control_provenance"]![0]!["revisionId"]);
        Assert.Equal("1.0.0", (string?)first["runs"]![runIndex]!["producer_semantic_version"]);
        Assert.Equal("unbound", (string?)Lead(first)["source_binding"]);
        Assert.Equal("shared", (string?)Lead(first)["result"]!["partialFingerprints"]!["fixture"]);
        Assert.True(JsonNode.DeepEquals(Lead(first), Lead(retry)));

        var second = Import(artifacts.Write("another.sarif", Sarif + "\n"));
        Assert.NotEqual((string?)Lead(first)["origin_id"], (string?)Lead(second)["origin_id"]);
        Assert.Equal(2, List(inventory)["artifacts"]!.AsArray().Count);
        Assert.Empty(List(other)["artifacts"]!.AsArray());
        Assert.Throws<InvalidDataException>(() => List(other, digest));

        using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = store, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        db.Open();
        using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT original FROM review_sarif_artifacts WHERE sha256=$digest";
        cmd.Parameters.AddWithValue("$digest", digest);
        Assert.Equal(File.ReadAllBytes(file), Assert.IsType<byte[]>(cmd.ExecuteScalar()));

        File.Delete(file);
        Assert.True(JsonNode.DeepEquals(Lead(first), Lead(List(inventory, digest))));
    }

    [Fact]
    public void InvalidSarifLeavesTheReviewStoreUncreated()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Example.cs", "public class Example {}");
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, "fixture/billing", null, out _);
        string store = Path.Combine(artifacts.Root, "memory.db");
        string file = artifacts.Write("invalid.sarif", Sarif.Replace("\"message\": {\"text\": \"Check the boundary.\"}", "\"message\": null", StringComparison.Ordinal));

        Assert.Throws<InvalidDataException>(() => ReviewBundles.LeadOperation(source.Root, inventory, store, file, null));
        Assert.False(File.Exists(store));
    }

    [Fact]
    public void SarifChecksEachLocationAndRecomputesProofAfterSourceChanges()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        string file = source.Write("Example file.cs", "public class Example {}\n");
        string inventory = Path.Combine(artifacts.Root, "inventory");
        string store = Path.Combine(artifacts.Root, "memory.db");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, "fixture/locations", null, out _);
        var snapshot = ReviewBundles.MemoryOperation("memory-snapshot", source.Root, inventory, store, null, null, null);
        var data = JsonNode.Parse(Sarif)!;
        var run = data["runs"]![0]!;
        run["versionControlProvenance"]![0]!["revisionId"] = (string?)snapshot["source_fingerprint"];
        run["originalUriBaseIds"] = JsonNode.Parse("""{"ROOT":{"uri":"./"}}""");
        run["artifacts"] = JsonNode.Parse("""[{"location":{"uri":"Example%20file.cs","uriBaseId":"ROOT"}}]""");
        run["results"]![0]!["locations"] = JsonNode.Parse("""
            [
              {"physicalLocation":{"artifactLocation":{"index":0},"region":{"startLine":1}}},
              {"physicalLocation":{"artifactLocation":{"uri":"Example%20file.cs","uriBaseId":"OTHER"}}},
              {"physicalLocation":{"artifactLocation":{"uri":"%2e%2e/Example.cs"}}},
              {"physicalLocation":{"artifactLocation":{"index":0},"region":{"startLine":2}}}
            ]
            """);
        string sarif = artifacts.Write("locations.sarif", data.ToJsonString());
        var imported = ReviewBundles.LeadOperation(source.Root, inventory, store, sarif, null);
        var lead = Assert.Single(imported["leads"]!.AsArray())!;
        Assert.Equal("partial", (string?)lead["source_binding"]);
        var bindings = lead["location_bindings"]!.AsArray();
        Assert.Equal("Example file.cs", (string?)bindings[0]!["path"]);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(file))), (string?)bindings[0]!["sha256"]);
        Assert.Equal(1, (int?)bindings[0]!["first_line"]);
        Assert.Equal("unresolved_uri_base", (string?)bindings[1]!["reason"]);
        Assert.Equal("invalid_or_outside_path", (string?)bindings[2]!["reason"]);
        Assert.Equal("unverified_line_range", (string?)bindings[3]!["reason"]);

        source.Write("Example file.cs", "public class Changed {}\n");
        string current = Path.Combine(artifacts.Root, "current");
        ReviewBundles.CreateInventory(source.Root, current, false, null, "fixture/locations", null, out _);
        var historical = ReviewBundles.LeadOperation(source.Root, current, store, null, (string?)imported["artifact_sha256"]);
        var old = Assert.Single(historical["leads"]!.AsArray())!;
        Assert.Equal((string?)lead["origin_id"], (string?)old["origin_id"]);
        Assert.Equal("unbound", (string?)old["source_binding"]);
        Assert.Equal("revision_mismatch", (string?)old["location_bindings"]![0]!["reason"]);
    }

    [Fact]
    public void LeadScopeRejectsAnotherCallerAndReplaysAnExistingSourceQuestion()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Policy.cs", """
            public static class Policy {
                public static string Caller(string label) { return label.Trim(); }
                public static string Other(string label) { return label.ToUpperInvariant(); }
            }
            """);
        string root = source.Root, output = artifacts.Root;
        string inventory = Path.Combine(output, "inventory"), store = Path.Combine(output, "memory.db");
        ReviewBundles.CreateInventory(root, inventory, false, null, "fixture/scope", null, out _);
        var snapshot = ReviewBundles.MemoryOperation("memory-snapshot", root, inventory, store, null, null, null);
        string project = (string)ReviewBundles.BindProject(root, inventory, "review", Path.Combine(output, "journal"), store, null)["project_run"]!;
        var sarif = JsonNode.Parse(Sarif)!;
        var run = sarif["runs"]![0]!;
        run["versionControlProvenance"]![0]!["revisionId"] = (string?)snapshot["source_fingerprint"];
        run["results"]![0]!["locations"] = JsonNode.Parse("""
            [
              {"physicalLocation":{"artifactLocation":{"uri":"Policy.cs"},"region":{"startLine":2}}},
              {"physicalLocation":{"artifactLocation":{"uri":"Policy.cs"},"region":{"startLine":3}}}
            ]
            """);
        var imported = ReviewBundles.LeadOperation(root, inventory, store, artifacts.Write("scope.sarif", sarif.ToJsonString()), null);
        string sha = (string)imported["artifact_sha256"]!, origin = (string)imported["leads"]![0]!["origin_id"]!;
        var plan = ReviewBundles.SourcePlan(root, inventory, [], false);
        string assignment = (string)Assert.Single(plan["assignments"]!.AsArray())!["id"]!;
        var match = JsonNode.Parse($$$"""
            {"origin_id":"{{{origin}}}","claim_id":"caller","disposition":"open","reason":"Check the caller scope.",
             "scope_locator":"/runs/0/results/0/locations/0","proposal":{
              "key":"caller","assignment_id":"{{{assignment}}}","capability":"database_query","cwes":["CWE-862"],
              "question":"Which label does this caller return?","mechanism":"Inspect the returned value.",
              "consequence":"The label should preserve its meaning.","priority":"value",
              "anchor":{"path":"Policy.cs","start_line":2,"end_line":2,"quote":"return label.Trim();"},
              "evidence":[{"path":"Policy.cs","start_line":2,"end_line":2,"quote":"return label.Trim();"}]}}
            """)!;
        string Input(string label, JsonNode row, JsonNode? fingerprint) => artifacts.Write(label + ".json", new JsonObject
        {
            ["schema_version"] = 1, ["inventory_fingerprint"] = fingerprint?.DeepClone(), ["reviewer"] = "fixture-reviewer",
            ["matches"] = new JsonArray(row.DeepClone())
        }.ToJsonString());
        var fingerprint = ReviewBundles.LeadMatch(project, sha, null, null)["inventory_fingerprint"];
        string request = Input("open", match, fingerprint), derived = Path.Combine(output, "derived");
        var packet = ReviewBundles.LeadMatch(project, sha, null, null, new(origin, null, null, null));
        Assert.Equal("Check the boundary.", (string?)packet["claim"]!["text"]);
        Assert.All(packet["citations"]!.AsArray(), c => Assert.Equal(64, ((string)c!["range_sha256"]!).Length));
        string packetFile = artifacts.Write("packet.json", packet.ToJsonString());
        string Draft(JsonObject data) => artifacts.Write("draft.json", new JsonObject
        {
            ["packet_id"] = packet["packet_id"]!.DeepClone(), ["match_request"] = data
        }.ToJsonString());
        string draft = Draft(JsonNode.Parse(File.ReadAllText(request))!.AsObject());
        JsonObject Validate(string saved, string response) => ReviewBundles.LeadMatch(project, sha, null, null, new(origin, saved, response, "fixture-model"));
        var proposed = Validate(packetFile, draft);
        Assert.Equal("proposal_only", (string?)proposed["status"]);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(draft))), (string?)proposed["output_sha256"]);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(packetFile))), (string?)proposed["input_sha256"]);
        Assert.Equal((string?)proposed["proposal_id"], (string?)Validate(packetFile, draft)["proposal_id"]);
        Assert.Empty(ReviewBundles.LeadMatch(project, sha, null, null)["match_receipts"]!.AsArray());
        packet["claim"]!["text"] = "Altered claim";
        Assert.Throws<InvalidDataException>(() => Validate(artifacts.Write("altered.json", packet.ToJsonString()), draft));
        var opened = ReviewBundles.LeadMatch(project, sha, request, derived);
        string id = (string)Assert.Single(opened["open_review_ids"]!.AsArray())!;
        Assert.True((bool)ReviewBundles.LeadMatch(project, sha, request, derived)["replayed"]!);
        string view = (string)opened["project_run"]!;
        var link = new JsonObject { ["origin_id"] = origin, ["claim_id"] = "other", ["disposition"] = "link",
            ["review_id"] = id, ["scope_locator"] = "/runs/0/results/0/locations/1", ["reason"] = "Probe the other caller." };
        var newFingerprint = ReviewBundles.LeadMatch(view, sha, null, null)["inventory_fingerprint"];
        Assert.Throws<InvalidDataException>(() => ReviewBundles.LeadMatch(view, sha, Input("wrong", link, newFingerprint), null));
    }
}
