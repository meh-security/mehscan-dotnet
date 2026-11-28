using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class NoSqlResearchTests
{
    [Fact]
    public void ComprehensiveGroupsSeparateOperationsThatUseTheSameConditionalOperand()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("captions.ts", """
            function clipCaption(value: string) { return value.slice(0, 12); }
            export function captions(req: any, lettersCollection: any, cardsCollection: any, compact: boolean) {
              const caption = req.query.caption;
              if (caption !== 'Welcome') return;
              const rendered = compact ? clipCaption(caption) : 'Welcome';
              lettersCollection.find({ $where: `this.caption === '${rendered}'` });
              cardsCollection.find({ '$where': "this.caption === '" + rendered + "'" });
            }
            """);

        var scan = source.Evidence();
        var markers = scan.Evidence.OfType<JavaScriptEvidence>()
            .Where(e => e.RuleId == "typescript-nosql-query-selector").ToArray();
        Assert.Equal(2, markers.Length);
        Assert.All(markers, marker => Assert.Equal("sensitive_operation", marker.Kind));
        Assert.DoesNotContain(scan.SecurityPaths ?? [], path => markers.Any(marker => marker.Id == path.SinkEvidenceId));

        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        JsonObject List(string selection, string? grouping = null)
        {
            Dictionary<string, string> options = new() { ["--selection"] = selection, ["--cwe"] = "CWE-943" };
            if (grouping != null) options["--group-by"] = grouping;
            return ReviewBundles.InventoryList(inventory, options);
        }

        var selected = List("comprehensive")["entries"]!.AsArray();
        var ids = selected.Select(e => (string)e!["review_id"]!).Order(StringComparer.Ordinal).ToArray();
        Assert.Equal(2, ids.Length);
        Assert.NotEqual(ids[0], ids[1]);
        Assert.Empty(List("value")["entries"]!.AsArray());
        Assert.Equal(ids, List("deferred")["entries"]!.AsArray().Select(e => (string)e!["review_id"]!).Order(StringComparer.Ordinal));
        Assert.All(selected, e => Assert.Equal("conditional_nosql_operand_research", (string?)e?["value_hint"]?["reason"]));
        var implementation = Assert.Single(List("comprehensive", "implementation")["groups"]!.AsArray())!;
        Assert.Equal("callable_range", (string?)implementation["grouping_basis"]);
        Assert.Equal(ids, implementation["review_ids"]!.AsArray().Select(i => (string)i!).Order(StringComparer.Ordinal));
        var contract = Assert.Single(List("comprehensive", "contract")["groups"]!.AsArray())!;
        Assert.Equal("bound_producer", (string?)contract["kind"]);
        Assert.Equal(ids, contract["review_ids"]!.AsArray().Select(i => (string)i!).Order(StringComparer.Ordinal));

        JsonObject Plan(string policy) => ReviewBundles.StateTemplate("state-plan-template", new()
        {
            ["--source-root"] = source.Root, ["--inventory"] = inventory, ["--policy"] = policy, ["--selection"] = "policy"
        });
        var value = Plan("value");
        Assert.All(ids, id => Assert.True(value["deferred_review_ids"]!.AsObject().ContainsKey(id)));
        var comprehensive = Plan("comprehensive");
        Assert.All(ids, id => Assert.Contains(comprehensive["selected_review_ids"]!.AsArray(), entry => (string?)entry == id));

        var packets = source.Reviews()["observation_reviews"]!.AsArray()
            .Where(review => ids.Contains((string?)review?["id"])).ToArray();
        Assert.Equal(2, packets.Length);
        Assert.All(packets, packet => Assert.Contains(packet!["facts"]!.AsArray(),
            fact => (string?)fact?["role"] == "nosql_conditional_value_context"));
    }

    [Theory]
    [InlineData("compact ? Number(req.query.size) : parseInt(req.query.size, 10)")]
    [InlineData("req.query.compact ? 'Welcome' : 'Greetings'")]
    [InlineData("true ? 'Welcome' : clipCaption(req.query.caption)")]
    public void ClosedBranchesAndRequestOnlyConditionsCreateNoFollowUp(string value)
    {
        using var source = new TestRepository();
        source.Write("captions.ts", $$"""
            function clipCaption(value: string) { return value.slice(0, 12); }
            export function captions(req: any, cardsCollection: any, compact: boolean) {
              const caption = {{value}};
              cardsCollection.find({ $where: `this.caption === '${caption}'` });
            }
            """);
        Assert.DoesNotContain(source.Evidence().Evidence.OfType<JavaScriptEvidence>(),
            evidence => evidence.Tags.Contains(JavaScriptDocument.ConditionalNoSqlResearchTag));
    }
}
