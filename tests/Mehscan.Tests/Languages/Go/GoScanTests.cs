using Mehscan.Testing;

namespace Mehscan.Go.Tests;

public sealed class GoScanTests
{
    [Fact]
    public void FollowsAliasedPackagesAndRequiresTheActualReceiver()
    {
        using var source = new TestRepository();
        source.Write("routes.go", """
            package books
            import (
                h "net/http"
                data "database/sql"
                commands "os/exec"
            )
            type fake struct{}
            func (fake) FormValue(string) string { return "label" }
            func (fake) Query(string) {}
            func catalogue(r *h.Request, db *data.DB, other fake) {
                label := r.FormValue("label")
                db.Query("select title from books order by " + label)
                db.Query("select title from books where title = ?", label)
                other.Query(other.FormValue("ignored"))
                commands.Command("catalogue")
                commands.Command(label).Run()
            }
            """);
        var scan = source.Evidence();
        var evidence = scan.Evidence.OfType<GoEvidence>().ToArray();
        var request = Assert.Single(evidence, e => e.Kind == "source" && e.Capability == "http_request_data");
        Assert.Equal("\"label\"", request.Captures!["name"].Text);
        var queries = evidence.Where(e => e is { Kind: "sink", Capability: "database_query" }).ToArray();
        Assert.Equal(2, queries.Length);
        Assert.Contains(queries[1].Context.OperandFacts!, f => f.RemainingChecks.Contains(GoDocument.FixedSqlProof));
        var paths = scan.SecurityPaths!;
        Assert.Contains(paths, p => p.SourceEvidenceId == request.Id && p.SinkEvidenceId == queries[0].Id && p.State == "propagated");
        Assert.Contains(paths, p => p.SourceEvidenceId == request.Id && p.SinkEvidenceId == queries[1].Id && p.State == "protected");
        var launch = Assert.Single(evidence, e => e is { Kind: "sink", Capability: "process_execution" });
        Assert.Equal("os/exec.Command", launch.SymbolResolution?.Canonical);
        Assert.Contains(paths, p => p.SinkEvidenceId == launch.Id && p.SourceEvidenceId == request.Id);
    }

    [Fact]
    public void KeepsEscapingAndUnresolvedSqlForComprehensiveReview()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("queries.go", """
            package books
            import "database/sql"
            const prefix = "select title "
            func rows(db *sql.DB, provider func() string, edit func(*string)) {
                db.Query(prefix + "from books")
                stmt := provider()
                db.Query(stmt)
                db.Query(stmt)
                escaped := "select title from books"
                edit(&escaped)
                db.Query(escaped)
            }
            """);
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        Assert.Empty(ReviewBundles.InventoryList(inventory, new(Selection: "value", Cwe: "CWE-89"))["entries"]!.AsArray());
        var rows = ReviewBundles.InventoryList(inventory, new(Selection: "deferred", Cwe: "CWE-89"));
        Assert.Equal(3, rows["entries"]!.AsArray().Count);
        var groups = ReviewBundles.InventoryList(inventory, new(Selection: "deferred", Grouping: "contract", Cwe: "CWE-89"))["groups"]!.AsArray();
        Assert.Contains(groups, group => (string?)group!["kind"] == "bound_producer" && group["review_ids"]!.AsArray().Count == 2);
    }

    [Fact]
    public void BindsCrossPackageCallsToTheirOwnModule()
    {
        using var source = new TestRepository();
        source.Write("go.mod", "module example.test/books\n\ngo 1.24\n");
        source.Write("library/search.go", """
            package library
            import "database/sql"
            func Titles(db *sql.DB, order string) {
                db.Query("select title from books order by " + order)
            }
            """);
        source.Write("route.go", """
            package books
            import (
                "database/sql"
                "net/http"
                books "example.test/books/library"
            )
            func catalogue(r *http.Request, db *sql.DB) {
                books.Titles(db, r.FormValue("sort"))
            }
            """);
        source.Write("unrelated/search.go", "package library\nfunc Titles(_ any, _ string) {}\n");
        var scan = source.Evidence();
        var summary = Assert.Single(scan.Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-sql-parameter-query-summary");
        Assert.Equal("route.go", summary.Location.Path);
        Assert.Contains(scan.SecurityPaths!, p => p.SinkEvidenceId == summary.Id);
    }
}
