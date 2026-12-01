using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonSqlTests
{
    [Fact]
    public void ClosesOnlyProvenQueryTextAndPreservesOpenSqlThroughInventory()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("storage.py", """
            from sqlalchemy import text as sql
            from sqlalchemy.orm import Session
            from flask import request

            def load(database: Session, lookup):
                statement = "SELECT title " "FROM books WHERE id = :id"
                database.execute(sql(statement), {"id": lookup})
                database.execute(sql(request.args["statement"]))
                sql(lookup)
            """);
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);

        var report = source.Evidence();
        var operations = report.Evidence.OfType<PythonEvidence>().Where(e => e.RuleId == "python-extended-sql-expression").ToArray();
        Assert.Equal(3, operations.Length);
        Assert.Equal("statement", operations[0].Captures!["query"].Text);
        Assert.Equal([PythonDocument.FixedSqlProof], Assert.Single(operations[0].Context.OperandFacts!, fact => fact.Role == "query").RemainingChecks);
        Assert.Contains(PythonDocument.SqlExpressionResearch, operations[2].Tags);
        var path = Assert.Single(report.SecurityPaths!);
        Assert.Equal(operations[1].Id, path.SinkEvidenceId);
        var bound = Assert.Single(report.Evidence.OfType<PythonEvidence>(), e => e.RuleId == "python-sql-parameterization");
        Assert.Equal("{\"id\": lookup}", bound.Captures!["parameters"].Text);
        var value = ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "database_query", Grouping: "implementation"));
        var full = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive", Capability: "database_query", Grouping: "implementation"));
        Assert.Equal(1, (int)value["matching_review_count"]!);
        Assert.Equal(2, (int)full["matching_review_count"]!);
    }

    [Fact]
    public void GroupsSqlReviewSitesByCallableRangeWhenMethodNamesRepeat()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("catalogue.py", """
            from sqlalchemy import text

            class Books:
                def lookup(self, phrase, catalog):
                    text(phrase)
                    text(catalog)

            class Authors:
                def lookup(self, name):
                    text(name)
            """);
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var list = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive", Capability: "database_query", Grouping: "implementation"));
        Assert.Equal(3, (int)list["matching_review_count"]!);
        Assert.Equal(2, (int)list["implementation_count"]!);
    }

    [Fact]
    public void ResolvesCompatiblePoolFieldWritesThroughAnOwnedConnectionHelper()
    {
        using var source = new TestRepository();
        source.Write("bookstore.py", """
            import oracledb as oracle

            class Store:
                def init(self, flag):
                    if flag:
                        self.pool = oracle.create_pool()
                    else:
                        self.pool = oracle.create_pool()

                def connection(self):
                    connection = self.pool.acquire()
                    connection.outputtypehandler = None
                    return connection

                def read(self, title):
                    with self.connection() as connection:
                        with connection.cursor() as cursor:
                            cursor.execute("SELECT title FROM books WHERE title = :title", {"title": title})
            """);
        var report = source.Evidence();
        var query = Assert.Single(report.Evidence.OfType<PythonEvidence>(), e => e.RuleId == "python-database-query");
        Assert.Equal([PythonDocument.FixedSqlProof], Assert.Single(query.Context.OperandFacts!, fact => fact.Role == "query").RemainingChecks);
        Assert.Single(report.Evidence.OfType<PythonEvidence>(), e => e.RuleId == "python-sql-parameterization");
    }

    [Fact]
    public void TracksDbApiCursorContextAndRejectsApplicationExecuteMethods()
    {
        using var source = new TestRepository();
        source.Write("storage.py", """
            import sqlite3 as sqlite
            from django.http import HttpRequest

            def read_books(request: HttpRequest, pretend):
                with sqlite.connect("catalogue.db") as connection:
                    cursor = connection.cursor()
                    title = request.GET["title"]
                    query = f"SELECT title FROM books WHERE title = {title}"
                    cursor.execute(query, None)
                    cursor.mogrify(query)
                pretend.execute(query)
            """);
        var report = source.Evidence();
        var query = Assert.Single(report.Evidence.OfType<PythonEvidence>(), e => e.RuleId == "python-database-query");
        Assert.Equal("query", query.Captures!["query"].Text);
        Assert.DoesNotContain(query.Context.OperandFacts!, fact => fact.Role == "query");
        Assert.DoesNotContain(report.Evidence.OfType<PythonEvidence>(), e => e.RuleId is "python-sql-parameterization" or "python-extended-sql-query");
        var path = Assert.Single(report.SecurityPaths!);
        Assert.Equal("propagated", path.State);
        Assert.Equal(query.Id, path.SinkEvidenceId);
    }

    [Fact]
    public void BindsDjangoConnectionRegistryAndClosesFixedSqlAlternatives()
    {
        using var source = new TestRepository();
        source.Write("storage.py", """
            from django.db import connection as default, connections as databases
            from django.http import HttpRequest

            def query(request: HttpRequest, alias, write):
                conn = databases[alias]
                with conn.cursor() as selected:
                    selected.execute(sql="SELECT name FROM books WHERE id = %s", params=[request.GET["id"]])
                with default.cursor() as cursor:
                    mode = "READ WRITE" if write else "READ ONLY"
                    cursor.execute(f"SET TRANSACTION {mode};")
                    cursor.execute(request.GET["query"])

            def application(databases, key):
                with databases[key].cursor() as cursor:
                    cursor.execute("custom")
            """);
        var report = source.Evidence();
        var queries = report.Evidence.OfType<PythonEvidence>().Where(row => row.RuleId == "python-database-query").ToArray();
        Assert.Equal(3, queries.Length);
        Assert.All(queries[..2], row => Assert.Contains(row.Context.OperandFacts!, fact => fact.RemainingChecks.Contains(PythonDocument.FixedSqlProof)));
        Assert.Equal(queries[2].Id, Assert.Single(report.SecurityPaths!).SinkEvidenceId);
        Assert.Single(report.Evidence.OfType<PythonEvidence>(), row => row.RuleId == "python-sql-parameterization");
    }
    [Fact]
    public void DefersOnlySqlWithBoundEnvironmentInputsAndCitesTheImportedDefinition()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("library/settings.py", """
            from os import getenv
            LIMIT = getenv("CATALOGUE_LIMIT", "20")
            """);
        source.Write("library/books.py", """
            from .settings import LIMIT as limit
            from sqlite3 import Connection

            def search(database: Connection, expression):
                database.execute(f"SELECT title FROM books LIMIT {limit}")
                database.execute(f"SELECT {expression} FROM books LIMIT {limit}")
            """);

        var path = source.Write("scope.txt", "library/books.py\n");
        var scope = ChangeRequest.Read(source.Repository, null, path, null, false, "files", "full");
        var results = source.Evidence(scope).Evidence.OfType<PythonEvidence>().ToArray();
        Assert.Equal(2, results.Length);
        var producer = Assert.Single(results[0].Context.OperandFacts!, fact => fact.Role == "query_producer");
        Assert.Equal("library/settings.py", producer.Location.Path);
        Assert.Contains(PythonDocument.SqlExpressionResearch, results[0].Tags);
        Assert.DoesNotContain(PythonDocument.SqlExpressionResearch, results[1].Tags);
        Assert.DoesNotContain(results[0].Context.OperandFacts!, fact => fact.RemainingChecks.Contains(PythonDocument.FixedSqlProof));

        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, scope, null, null, out _);
        var value = ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "database_query", Grouping: "implementation"));
        var full = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive", Capability: "database_query", Grouping: "implementation"));
        Assert.Equal(1, (int)value["matching_review_count"]!);
        Assert.Equal(2, (int)full["matching_review_count"]!);
        Assert.Equal(1, (int)full["implementation_count"]!);
    }
}
