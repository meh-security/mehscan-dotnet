using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class SqlComprehensiveTests
{
    [Fact]
    public void FixedQueryTextAndSeparateValuesStayInEvidence()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("catalog.ts", """
            import { Pool } from 'pg';
            import knex from 'knex';
            import postgres from 'postgres';
            const pool = new Pool();
            const catalog = knex({client: 'pg'});
            const db = postgres();
            const column = () => 'title';
            function projection() { return `select ${column()}`; }
            export function list(recent: boolean, label: string) {
              const stmt = recent ? projection() + ' from journals' : 'select title from books';
              pool.query(stmt);
              pool.query({ text: 'select title from books where title = $1', values: [label] });
              catalog.raw((`select ${'title'} from books`) as string);
              db.unsafe('select title from ' + 'journals');
            }
            """);
        var evidence = source.Evidence().Evidence.OfType<JavaScriptEvidence>().Where(e => e.Capability == "database_query").ToArray();
        Assert.Equal(4, evidence.Length);
        Assert.All(evidence, item => Assert.Contains(item.Context.OperandFacts!, fact =>
            fact.RemainingChecks.SequenceEqual([JavaScriptDocument.FixedSqlTextProof]) && fact.Location == item.Captures!["query"].Location &&
            fact.Value == item.Captures["query"].Text));
        var configuration = Assert.Single(evidence, e => e.Captures!.ContainsKey("query_config"));
        Assert.Equal("[label]", configuration.Captures!["parameters"].Text);
        string inventory = Inventory(source, artifacts);
        Assert.Empty(List(inventory, "comprehensive")["entries"]!.AsArray());
        Assert.Equal(4, JsonNode.Parse(File.ReadAllText(Path.Combine(inventory, "inventory.json")))!["admission_audit"]!["closed_operands"]!.AsArray().Count);
    }

    [Fact]
    public void ComprehensiveGroupsSeparateSqlCallsAndPreservesTheRequestPath()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("catalog.js", """
            const { Pool } = require('pg');
            const pool = new Pool();
            export function list(req, provider) {
              pool.query({ text: req.query.statement, values: [] });
              const statement = provider();
              pool.query(statement);
              pool.query(statement);
            }
            """);
        string inventory = Inventory(source, artifacts);
        var value = Assert.Single(List(inventory, "value")["entries"]!.AsArray())!;
        Assert.Equal("path", (string?)value["review_kind"]);
        var deferred = List(inventory, "deferred")["entries"]!.AsArray();
        Assert.Equal(2, deferred.Count);
        var ids = deferred.Select(e => (string)e!["review_id"]!).ToHashSet(StringComparer.Ordinal);
        Assert.Equal(2, ids.Count);
        var group = Assert.Single(List(inventory, "deferred", "contract")["groups"]!.AsArray())!;
        Assert.Equal("bound_producer", (string?)group["kind"]);
        Assert.True(ids.SetEquals(group["review_ids"]!.AsArray().Select(e => (string)e!)));
        var plan = ReviewBundles.StateTemplate("state-plan-template", new()
        {
            ["--source-root"] = source.Root, ["--inventory"] = inventory, ["--policy"] = "comprehensive", ["--selection"] = "policy"
        });
        Assert.True(ids.Append((string)value["review_id"]!).ToHashSet().SetEquals(plan["selected_review_ids"]!.AsArray().Select(e => (string)e!)));
        var packets = source.Reviews()["observation_reviews"]!.AsArray().Where(e => ids.Contains((string)e!["id"]!)).ToArray();
        Assert.Equal(2, packets.Length);
        Assert.All(packets, packet => Assert.Contains(packet!["facts"]!.AsArray(), fact => (string?)fact?["role"] == "query_producer_context"));
    }

    [Fact]
    public void MutationsAndUnknownQueryObjectSlotsStayReviewable()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("catalog.js", """
            import { Pool } from 'pg';
            const pool = new Pool();
            export function laterWrite(provider, again) {
              let query = 'select title from books';
              do { pool.query(query); query = provider(); } while (again());
            }
            export function destructured(provider) {
              let sql = 'select title from books';
              ({sql} = provider());
              pool.query(sql);
            }
            export function wrappedAssignment(provider) {
              let statement = 'select title from books';
              (statement) = provider();
              pool.query(statement);
            }
            export function spread(provider) {
              pool.query({ text: 'select title from books', ...provider() });
            }
            export function openHelper(provider) {
              const sql = () => provider();
              pool.query(sql());
            }
            """);
        source.Write("eval.js", """
            const sql = 'select title from books';
            function dynamicScope(pool, script) {
              (eval)(script);
              pool.query(sql);
            }
            """);
        source.Write("escaped.js", """
            export function escapedBinding(pool, provider) {
              let sql = 'select title from books';
              \u0073ql = provider();
              pool.query(sql);
            }
            """);
        var deferred = List(Inventory(source, artifacts), "deferred")["entries"]!.AsArray();
        Assert.Equal(["destructured", "dynamicScope", "escapedBinding", "laterWrite", "openHelper", "spread", "wrappedAssignment"],
            deferred.Select(e => (string)e!["symbol"]!).Order(StringComparer.Ordinal));
    }

    private static string Inventory(TestRepository source, TestRepository artifacts)
    {
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        return inventory;
    }

    private static JsonObject List(string inventory, string selection, string? grouping = null)
    {
        Dictionary<string, string> options = new() { ["--selection"] = selection, ["--cwe"] = "CWE-89" };
        if (grouping != null) options["--group-by"] = grouping;
        return ReviewBundles.InventoryList(inventory, options);
    }
}
