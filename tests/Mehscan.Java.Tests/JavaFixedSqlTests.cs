using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Java.Tests;

public sealed class JavaFixedSqlTests
{
    [Fact]
    public void FixedTextStaysInEvidenceWithoutSchedulingASqlReview()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Catalog.java", $$""""
            import java.sql.Statement;
            class Catalog {
                static class Columns {
                    private final String table;
                    Columns() { this.table = "from books"; }
                    String projection() {
                        var text = new StringBuilder("select title ");
                        text.append(table).append(" where category = ?");
                        return text.toString();
                    }
                }
                void mapper(Statement db) throws Exception {
                    final Columns columns = new Columns();
                    db.executeQuery(columns.projection() + " order by title");
                }
                void alternatives(Statement db, boolean summaries) throws Exception {
                    String query = summaries ? "select title from books" : "select title from journals";
                    db.executeQuery(query);
                }
                void textBlock(Statement db) throws Exception {
                    db.executeQuery("""
                        select title from books
                        """);
                }
                void inlineBuilder(Statement db) throws Exception {
                    db.executeQuery(new StringBuilder("select ").append("title from books").toString());
                }
                void longTextBlock(Statement db) throws Exception {
                    db.executeQuery("""
                        select title from books -- {{new string('a', 600)}}
                        """);
                }
            }
            """");

        var evidence = source.Evidence().Evidence.OfType<JavaEvidence>().Where(e => e.RuleId == "java-database-query").ToArray();
        Assert.Equal(5, evidence.Length);
        Assert.All(evidence, item => Assert.Contains(item.Context.OperandFacts!, fact =>
            fact.RemainingChecks.SequenceEqual([JavaDocument.FixedSqlTextProof]) && fact.Location == item.Captures!["query"].Location &&
            fact.Value == item.Captures["query"].Text));
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        Assert.Empty(ReviewBundles.InventoryList(inventory, new() { ["--selection"] = "comprehensive" })["entries"]!.AsArray());
        var audit = JsonNode.Parse(File.ReadAllText(Path.Combine(inventory, "inventory.json")))!["admission_audit"];
        Assert.Equal(5, audit!["closed_operands"]!.AsArray().Count);
    }

    [Fact]
    public void OpenDispatchAndMutableTextStayInComprehensive()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Catalog.java", """
            import java.sql.Statement;
            class Catalog {
                private final String query = "select title from books";
                static class Columns {
                    String fragment() { return "title from books"; }
                }
                interface Source { String fragment(); }
                interface SqlConsumer { void accept(String query) throws Exception; }
                void virtualCall(Statement db, Columns columns) throws Exception {
                    db.executeQuery("select " + columns.fragment());
                }
                void overridden(Statement db, Source source) throws Exception {
                    final Columns columns = new Columns() {
                        String fragment() { return source.fragment(); }
                    };
                    db.executeQuery("select " + columns.fragment());
                }
                void mutable(Statement db, Source source) throws Exception {
                    var text = new StringBuilder("select title from books");
                    text.append(source.fragment());
                    db.executeQuery(text.toString());
                }
                void escaped(Statement db) throws Exception {
                    var text = new StringBuilder("select title from books");
                    publish(text);
                    db.executeQuery(text.toString());
                }
                void choice(Statement db, boolean summaries, Source source) throws Exception {
                    db.executeQuery(summaries ? "select title from books" : source.fragment());
                }
                void nextIteration(Statement db, Source source, boolean repeat) throws Exception {
                    String query = "select title from books";
                    do {
                        db.executeQuery(query);
                        query = source.fragment();
                    } while (repeat);
                }
                void lambdaShadow(Statement db) {
                    SqlConsumer consumer = query -> db.executeQuery(query);
                }
                void patternShadow(Statement db, Object candidate) throws Exception {
                    if (candidate instanceof String query) db.executeQuery(query);
                }
                void publish(Object value) {}
            }
            """);

        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var queued = ReviewBundles.InventoryList(inventory, new() { ["--selection"] = "deferred" });
        Assert.Equal(["choice", "escaped", "lambdaShadow", "mutable", "nextIteration", "overridden", "patternShadow", "virtualCall"],
            queued["entries"]!.AsArray().Select(item => (string)item!["symbol"]!).Order(StringComparer.Ordinal));
        var loop = Assert.Single(source.Evidence().Evidence.OfType<JavaEvidence>(), e => e.RuleId == "java-database-query" && e.EnclosingSymbol == "nextIteration");
        Assert.Equal("unknown", loop.Context.Literals!["query"].State);
    }
}
