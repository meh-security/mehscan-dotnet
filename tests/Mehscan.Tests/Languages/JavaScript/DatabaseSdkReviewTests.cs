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

    [Fact]
    public void KnexDefersAnUnresolvedHelperInsideSqlInterpolation()
    {
        using var source = new TestRepository();
        source.Write("catalog.ts", """
            import knex from 'knex';
            import { column } from 'catalog-format';
            const catalog = knex({ client: 'pg' });
            export function unresolvedStatement(req: any) {
              return catalog.raw(`select ${column(req.query.title)} from catalog`);
            }
            """);

        Assert.Empty(source.Evidence().SecurityPaths ?? []);
        var deferred = Assert.Single(ReviewEntries(source, "typescript-extended-sql-query", "deferred"));
        Assert.Equal("unresolvedStatement", (string?)deferred["symbol"]);
    }

    [Fact]
    public void MongoFindTracesFilterStructureAndDefersAnUnresolvedFilterProducer()
    {
        using var source = new TestRepository();
        source.Write("catalog.ts", """
            import * as Driver from 'mongodb';
            const client = new Driver.MongoClient('mongodb://localhost');
            const db = client.db('sample');
            const collection = db.collection('catalog');
            const catalog = collection;
            export function fixedFilter(req: any) {
              const section = String(req.query.section);
              return collection.find({ section, title: `${req.query.title}` });
            }
            export function callerFilter(filter: Record<string, string>) {
              return catalog.find(filter);
            }
            export function requestFilter(req: any) {
              const allowedFilter = { edition: 'daily' };
              if (req.body.filter !== allowedFilter) return [];
              return catalog.find({ section: String(req.query.section), ...req.body.filter });
            }
            """);

        const string rule = "typescript-extended-nosql-query";
        var report = source.Evidence();
        var evidence = report.Evidence.OfType<JavaScriptEvidence>().Where(e => e.RuleId == rule).ToArray();
        Assert.Equal(3, evidence.Length);
        var fixedFilter = Assert.Single(evidence, e => e.EnclosingSymbol == "fixedFilter");
        Assert.Equal("mongodb.Collection.find", fixedFilter.SymbolResolution!.Canonical);
        Assert.Contains("query-role:structured-filter", fixedFilter.Tags);
        var path = Assert.Single(report.SecurityPaths!);
        Assert.Equal(Assert.Single(evidence, e => e.EnclosingSymbol == "requestFilter").Id, path.SinkEvidenceId);
        AssertQueues(source, rule, "requestFilter", "callerFilter");
    }

    [Theory]
    [InlineData("import { MongoClient } from 'mongodb';", "const collection = { find(filter: any) { return filter; } }; collection.find({});")]
    [InlineData("import { MongoClient } from 'mongodb';", "const client = { db: () => ({ collection: () => ({ find: () => [] }) }) }; client.db().collection().find({});")]
    [InlineData("import type { MongoClient } from 'mongodb';", "const client = new MongoClient('mongodb://localhost'); client.db().collection().find({});")]
    [InlineData("import { MongoClient } from 'mongodb';", "const collection = new MongoClient('mongodb://localhost').db().collection(); const alias = collection; alias['find'] = () => []; collection.find({});")]
    public void MongoFindRequiresTheDriverAndAnUnchangedCollectionMethod(string import, string body)
    {
        using var source = new TestRepository();
        source.Write("catalog.ts", $"{import}\n{body}");
        Assert.DoesNotContain(source.Evidence().Evidence.OfType<JavaScriptEvidence>(),
            evidence => evidence.RuleId == "typescript-extended-nosql-query");
    }

    [Fact]
    public void MongoFindIgnoresOverwrittenFieldsAndDefersEscapedFilterAliases()
    {
        using var source = new TestRepository();
        source.Write("catalog.js", """
            const { MongoClient } = require('mongodb');
            const collection = new MongoClient('mongodb://localhost').db('sample').collection('catalog');
            export function overwrittenFilter(req) {
              return collection.find({ section: req.query.section, section: 'daily' });
            }
            export function escapedFilter(req) {
              const filter = { section: req.query.section };
              inspect(filter);
              return collection.find(filter);
            }
            """);

        const string rule = "javascript-extended-nosql-query";
        var report = source.Evidence();
        var evidence = report.Evidence.OfType<JavaScriptEvidence>().Where(e => e.RuleId == rule).ToArray();
        Assert.Equal(2, evidence.Length);
        Assert.Contains("query-role:structured-filter", Assert.Single(evidence, e => e.EnclosingSymbol == "overwrittenFilter").Tags);
        Assert.Contains("filter", Assert.Single(evidence, e => e.EnclosingSymbol == "escapedFilter").Captures!.Keys);
        Assert.Empty(report.SecurityPaths ?? []);

        var deferred = Assert.Single(ReviewEntries(source, rule, "deferred"));
        Assert.Equal("escapedFilter", (string?)deferred["symbol"]);
    }

    private static JsonObject[] ReviewEntries(TestRepository source, string rule, string selection)
    {
        using var artifacts = new TestRepository();
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        return ReadEntries(inventory, rule, selection);
    }

    private static JsonObject[] ReadEntries(string inventory, string rule, string selection) =>
        ReviewBundles.InventoryList(inventory, new() { ["--selection"] = selection })["entries"]!
            .AsArray().OfType<JsonObject>().Where(e => (string?)e["rule_id"] == rule).ToArray();

    private static void AssertQueues(TestRepository source, string rule, string valueSymbol, string deferredSymbol)
    {
        using var artifacts = new TestRepository();
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);

        var value = Assert.Single(ReadEntries(inventory, rule, "value"));
        var deferred = Assert.Single(ReadEntries(inventory, rule, "deferred"));
        Assert.Equal("path", (string?)value["review_kind"]);
        Assert.Equal(valueSymbol, (string?)value["symbol"]);
        Assert.Equal("observation", (string?)deferred["review_kind"]);
        Assert.Equal(deferredSymbol, (string?)deferred["symbol"]);
        Assert.Equal("sdk_query_operand_research", (string?)deferred["value_hint"]?["reason"]);
        Assert.Equal(2, ReadEntries(inventory, rule, "comprehensive").Length);
    }
}
