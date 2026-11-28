using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class DatabaseSdkReviewTests
{
    [Fact]
    public void KnexRawSeparatesBoundValuesAndDefersAnUnresolvedSqlProducer()
    {
        using var source = new TestRepository();
        source.Write("catalog.ts", """
            import { knex as connect } from 'knex';
            const catalog = connect({ client: 'pg' });
            const reader = catalog;
            export function fixedQuery(req: any) {
              return reader.raw('select ? as title', [req.query.title]);
            }
            export function callerQuery(statement: string) {
              return reader.raw(statement);
            }
            export function requestQuery(req: any) {
              const statement = req.query.statement;
              if (statement !== 'select ? as title') return [];
              return reader.raw(statement, ['Guide']);
            }
            """);

        const string rule = "typescript-extended-sql-query";
        var report = source.Evidence();
        var evidence = report.Evidence.OfType<JavaScriptEvidence>().Where(e => e.RuleId == rule).ToArray();
        Assert.Equal(3, evidence.Length);
        var fixedQuery = Assert.Single(evidence, e => e.EnclosingSymbol == "fixedQuery");
        Assert.Equal("knex.Knex.raw", fixedQuery.SymbolResolution!.Canonical);
        Assert.Equal("[req.query.title]", fixedQuery.Captures!["parameters"].Text);
        var path = Assert.Single(report.SecurityPaths!);
        Assert.Equal(Assert.Single(evidence, e => e.EnclosingSymbol == "requestQuery").Id, path.SinkEvidenceId);
        Assert.Empty(path.ProtectionEvidenceIds ?? []);
        AssertQueues(source, rule, "requestQuery", "callerQuery");
    }

    [Theory]
    [InlineData("const catalog = { raw(value: string) { return value; } }; catalog.raw('select 1');")]
    [InlineData("function send(connect: any) { connect({}).raw('select 1'); }")]
    [InlineData("const catalog = connect({}); const alias = catalog; alias['raw'] = () => []; catalog.raw('select 1');")]
    public void KnexRequiresTheImportedFactoryAndAnUnchangedRawMethod(string body)
    {
        using var source = new TestRepository();
        source.Write("catalog.ts", $$"""
            import connect from 'knex';
            {{body}}
            """);
        Assert.DoesNotContain(source.Evidence().Evidence.OfType<JavaScriptEvidence>(),
            evidence => evidence.RuleId == "typescript-extended-sql-query");
    }

    private static void AssertQueues(TestRepository source, string rule, string valueSymbol, string deferredSymbol)
    {
        using var artifacts = new TestRepository();
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);

        JsonObject[] Entries(string selection) => ReviewBundles.InventoryList(inventory, new() { ["--selection"] = selection })["entries"]!
            .AsArray().OfType<JsonObject>().Where(e => (string?)e["rule_id"] == rule).ToArray();
        var value = Assert.Single(Entries("value"));
        var deferred = Assert.Single(Entries("deferred"));
        Assert.Equal("path", (string?)value["review_kind"]);
        Assert.Equal(valueSymbol, (string?)value["symbol"]);
        Assert.Equal("observation", (string?)deferred["review_kind"]);
        Assert.Equal(deferredSymbol, (string?)deferred["symbol"]);
        Assert.Equal("sdk_query_operand_research", (string?)deferred["value_hint"]?["reason"]);
        Assert.Equal(2, Entries("comprehensive").Length);
    }
}
