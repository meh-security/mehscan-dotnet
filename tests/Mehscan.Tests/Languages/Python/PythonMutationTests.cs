using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonMutationTests
{
    [Fact]
    public void ReviewsOneBoundMutationPerHandlerAcrossRouteAliases()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("service/api.py", """
            from asyncio import to_thread
            from fastapi import FastAPI
            from sqlalchemy import text, update
            from sqlalchemy.ext.asyncio import AsyncSession
            from .store import change, read, async_change, clean_temporary

            app = FastAPI()

            @app.delete("/notes/{name}")
            @app.post("/notes/{name}/remove")
            async def remove_note(name: str):
                await to_thread(change, name=name)

            @app.get("/read/{name}")
            def read_route(name: str):
                change(name=name)

            @app.post("/lookup")
            def lookup():
                read()
                return text("DELETE FROM notes WHERE id = :name")

            @app.post("/cleanup")
            def temporary_cleanup():
                clean_temporary()

            @app.post("/ignored/{name}")
            async def ignored(name: str, store, db: AsyncSession):
                to_thread(change, name=name)
                async_change(name=name)
                store.execute("DELETE FROM notes")
                db.execute(text("DELETE FROM notes"))

            @app.put("/notes/{name}")
            async def update_note(name: str, db: AsyncSession):
                await db.execute(text("UPDATE notes SET archived = 1 WHERE id = :name"), {"name": name})
                await db.execute(update(notes).where(notes.c.id == name).values(archived=True))
            """);
        source.Write("service/store.py", """
            import sqlite3
            from os import unlink
            from tempfile import NamedTemporaryFile

            def change(*, name):
                unlink(name)
                connection = sqlite3.connect("notes.sqlite")
                connection.execute("DELETE FROM notes WHERE id = ?", (name,))

            def read():
                connection = sqlite3.connect("notes.sqlite")
                connection.execute("SELECT id FROM notes")

            def clean_temporary():
                temporary = NamedTemporaryFile(delete=False)
                temporary.close()
                unlink(temporary.name)

            async def async_change(*, name):
                unlink(name)
            """);

        Assert.DoesNotContain(source.Evidence().Evidence.OfType<PythonEvidence>(), e => e.RuleId == PythonDocument.MutationRule);
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var value = ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "authorization"));
        var comprehensive = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive", Capability: "authorization", Grouping: "implementation"));
        Assert.Equal(0, (int)value["matching_count"]!);
        Assert.Equal(2, (int)comprehensive["matching_review_count"]!);
        Assert.Equal(2, (int)comprehensive["implementation_count"]!);

        var saved = JsonNode.Parse(File.ReadAllText(Path.Combine(inventory, "scan-cache.json")))!;
        var proofs = saved["scan"]!["evidence"]!.AsArray().Where(e => (string?)e!["rule_id"] == PythonDocument.MutationRule).ToArray();
        var removal = Assert.Single(proofs, marker => (string?)marker!["enclosing_symbol"] == "remove_note")!;
        Assert.Equal(2, removal["context"]!["http_routes"]!.AsArray().Count);
        var facts = removal["context"]!["operand_facts"]!.AsArray();
        Assert.Contains(facts, fact => (string?)fact!["role"] == "mutation_handoff" && (string?)fact["location"]!["path"] == "service/api.py");
        Assert.Equal(new[] { "os.unlink", "SQL DELETE" }, facts.Where(fact => (string?)fact!["role"] == "mutation_effect")
            .Select(fact => (string?)fact!["value"]));
        Assert.All(facts.Where(fact => (string?)fact!["role"] == "mutation_effect"),
            fact => Assert.Equal("service/store.py", (string?)fact!["location"]!["path"]));
        var update = Assert.Single(proofs, marker => (string?)marker!["enclosing_symbol"] == "update_note")!;
        Assert.Equal(new[] { "SQL UPDATE", "SQLAlchemy UPDATE" }, update["context"]!["operand_facts"]!.AsArray()
            .Where(fact => (string?)fact!["role"] == "mutation_effect").Select(fact => (string?)fact!["value"]));

        var unlink = Assert.Single(facts, fact => (string?)fact!["value"] == "os.unlink")!;
        int line = (int)unlink["location"]!["start"]!["line"]!;
        var changes = source.Changes("full", new ChangedFile("service/store.py", "modified", ChangedLines: [new(line, line)]));
        string changedInventory = Path.Combine(artifacts.Root, "changed");
        ReviewBundles.CreateInventory(source.Root, changedInventory, false, changes, null, null, out _);
        var changedReviews = ReviewBundles.InventoryList(changedInventory, new(Selection: "comprehensive", Capability: "authorization"));
        var changed = Assert.Single(changedReviews["entries"]!.AsArray())!;
        Assert.Equal("remove_note", (string?)changed["symbol"]);
    }
}
