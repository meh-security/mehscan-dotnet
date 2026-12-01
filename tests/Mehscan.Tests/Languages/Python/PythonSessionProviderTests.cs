using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonSessionProviderTests
{
    [Fact]
    public void ResolvesEnteredSessionProvidersThroughAnOwnedInstance()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("service/sessions.py", """
            from contextlib import asynccontextmanager as scope
            from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

            factory = async_sessionmaker(engine)

            @scope
            async def managed():
                async with factory() as database:
                    yield database

            @scope
            async def reuse(previous=None):
                if isinstance(previous, AsyncSession) and shared:
                    yield previous
                else:
                    async with managed() as connection:
                        yield connection
            """);
        source.Write("service/store.py", """
            from sqlalchemy import select, text, update
            from .sessions import reuse

            class Store:
                async def change(self, key, statement):
                    async with reuse() as database:
                        await database.execute(text(statement), {"key": key})
                        await database.execute(update(records).where(records.c.key == key).values(active=False))
                        await database.get(Record, key)
                        await database.execute(select(Record).where(Record.id == key))

                async def unentered(self, statement):
                    manager = reuse()
                    await manager.execute(text(statement))

            entries = Store()
            """);
        source.Write("service/routes.py", """
            from fastapi import FastAPI, Request
            from .store import entries as records

            api = FastAPI()

            @api.post("/records/{key}")
            async def change(key: str, request: Request):
                await records.change(key, request.query_params["statement"])
            """);
        var report = source.Evidence();
        var evidence = report.Evidence.OfType<PythonEvidence>().ToArray();
        var bound = Assert.Single(evidence, row => row.RuleId == "python-extended-sql-expression" && row.EnclosingSymbol == "change");
        Assert.DoesNotContain(PythonDocument.SqlExpressionResearch, bound.Tags);
        Assert.Contains(bound.Context.OperandFacts!, fact => fact.Role == "database_receiver" && fact.Location.Path == "service/sessions.py");
        var opaque = Assert.Single(evidence, row => row.RuleId == "python-extended-sql-expression" && row.EnclosingSymbol == "unentered");
        Assert.Contains(PythonDocument.SqlExpressionResearch, opaque.Tags);
        Assert.Equal(bound.Id, Assert.Single(report.SecurityPaths!, path => path.Capability == "database_query").SinkEvidenceId);
        Assert.Equal(2, report.SecurityPaths!.Count(path => path.Capability == "resource_access"));

        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var reviews = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive", Capability: "authorization"));
        Assert.Single(reviews["entries"]!.AsArray());
    }
}
