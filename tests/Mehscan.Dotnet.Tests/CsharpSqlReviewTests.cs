using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Dotnet.Tests;

public sealed class CsharpSqlReviewTests
{
    [Fact]
    public void FixedStatementsAcrossAdoNetAndDapperKeepAnAuditableProof()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Catalog.cs", """"
            using System.Data;
            using System.Data.SqlClient;
            using System.Text;
            using Dapper;

            class Catalog
            {
                private readonly string Suffix = " from books";
                private string Select(bool unused) => "select other";
                private string Select() => "select title" + this.Suffix;
                void Alternatives(bool titles, string label, SqlCommand command, IDbConnection db)
                {
                    string sql = titles ? Select() : "select title from journals";
                    command.CommandText = sql;
                    db.Query(sql: "select title from books where title = @label", param: new { label });
                    var definition = new CommandDefinition(Select(), parameters: new { label });
                    db.Query(command: definition);
                }
                void FromBuilder(bool order)
                {
                    var text = new StringBuilder("select ");
                    text.Append("title").Append(" from books");
                    if (order) text.Append(" order by title");
                    _ = new SqlCommand(text.ToString());
                    _ = new SqlCommand("""
                        select title from books
                        """);
                    const string column = "title";
                    _ = new SqlCommand($"select {column} from books");
                    _ = new SqlCommand(order switch { true => "select title from books", false => "select title from journals" });
                }
            }
            """");

        var sql = source.Evidence().Evidence.OfType<DotnetEvidence>().Where(e => e.Capability == "database_query").ToArray();
        Assert.Equal(7, sql.Length);
        Assert.All(sql, e => Assert.Contains(e.Context.OperandFacts!, f => f.RemainingChecks.SequenceEqual([CsharpDocument.FixedSqlTextProof]) &&
            f.Location == e.Captures!["query"].Location && f.Value == e.Captures["query"].Text));
        var inventory = new SqlInventory(source, artifacts);
        Assert.Empty(inventory.List("comprehensive")["entries"]!.AsArray());
        var audit = JsonNode.Parse(File.ReadAllText(Path.Combine(inventory.Directory, "inventory.json")))!["admission_audit"]!;
        Assert.Equal(7, audit["closed_operands"]!.AsArray().Count);
    }

    [Fact]
    public void ComprehensiveGroupsUnresolvedQueriesAndPreservesTheirIndividualAnchors()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Catalog.cs", """
            using System;
            using System.Data.SqlClient;
            using Microsoft.AspNetCore.Mvc;
            class Catalog : Controller
            {
                [HttpGet]
                public void Browse([FromQuery] string query, Func<string> provider)
                {
                    _ = new SqlCommand(query);
                    string statement = provider();
                    _ = new SqlCommand(statement);
                    _ = new SqlCommand(statement);
                }
            }
            """);
        var inventory = new SqlInventory(source, artifacts);
        var value = Assert.Single(inventory.List("value")["entries"]!.AsArray())!;
        Assert.Equal("path", (string?)value["review_kind"]);
        var deferred = inventory.List("deferred")["entries"]!.AsArray();
        Assert.Equal(2, deferred.Count);
        Assert.All(deferred, row => Assert.Equal("sdk_query_operand_research", (string?)row?["value_hint"]?["reason"]));
        var ids = deferred.Select(row => (string)row!["review_id"]!).ToHashSet(StringComparer.Ordinal);
        Assert.Equal(2, ids.Count);
        var group = Assert.Single(inventory.List("deferred", "contract")["groups"]!.AsArray())!;
        Assert.Equal("bound_producer", (string?)group["kind"]);
        Assert.True(ids.SetEquals(group["review_ids"]!.AsArray().Select(row => (string)row!)));
        var planned = inventory.Plan("comprehensive")["selected_review_ids"]!.AsArray();
        Assert.True(ids.Append((string)value["review_id"]!).ToHashSet().SetEquals(planned.Select(row => (string)row!)));
        var packets = source.Reviews()["observation_reviews"]!.AsArray().Where(e => ids.Contains((string)e!["id"]!)).ToArray();
        Assert.Equal(2, packets.Length);
        Assert.All(packets, packet => Assert.Contains(packet!["facts"]!.AsArray(), fact => (string?)fact?["role"] == "query_producer_context"));
    }

    [Fact]
    public void AssignmentsRefAliasesAndUnknownHelpersBlockFixedSqlProof()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Catalog.cs", """
            using System;
            using System.Data.SqlClient;
            using System.Text;
            class Catalog
            {
                private readonly string Template = "select title from books";
                protected virtual string Projection() => "title";
                void Reassigned(Func<string> source, bool more)
                {
                    string sql = "select title from books";
                    do { _ = new SqlCommand(sql); sql = source(); } while (more);
                }
                void Escaped(ref string external)
                {
                    string sql = "select title from books";
                    ref string alias = ref sql;
                    alias = external;
                    _ = new SqlCommand(sql);
                }
                void Virtual() => _ = new SqlCommand("select " + Projection() + " from books");
                void Pattern(object input)
                {
                    if (input is string Template) _ = new SqlCommand(Template);
                }
                void Builder(Func<string> source)
                {
                    var sql = new StringBuilder("select ");
                    sql.Append(source());
                    _ = new SqlCommand(sql.ToString());
                }
                void Append(SqlCommand command) => command.CommandText += " order by title";
            }
            """);
        var inventory = new SqlInventory(source, artifacts);
        var deferred = inventory.List("deferred")["entries"]!.AsArray();
        Assert.Equal(["Append", "Builder", "Escaped", "Pattern", "Reassigned", "Virtual"],
            deferred.Select(entry => (string)entry!["symbol"]!).Order(StringComparer.Ordinal));
    }

    private sealed class SqlInventory
    {
        private readonly string root;
        public string Directory { get; }

        public SqlInventory(TestRepository source, TestRepository artifacts)
        {
            root = source.Root;
            Directory = Path.Combine(artifacts.Root, "inventory");
            ReviewBundles.CreateInventory(root, Directory, false, null, null, null, out _);
        }

        public JsonObject List(string selection, string? grouping = null)
        {
            Dictionary<string, string> options = new() { ["--selection"] = selection, ["--cwe"] = "CWE-89" };
            if (grouping != null) options["--group-by"] = grouping;
            return ReviewBundles.InventoryList(Directory, options);
        }

        public JsonObject Plan(string policy) => ReviewBundles.StateTemplate("state-plan-template", new()
        {
            ["--source-root"] = root, ["--inventory"] = Directory, ["--policy"] = policy, ["--selection"] = "policy"
        });
    }
}
