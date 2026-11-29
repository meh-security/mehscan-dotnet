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
    public void InferredExcerptSymbolsRoundTripThroughReviewInventory()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("excerpt.go", """
            package books
            func redirect(destination string) { http.Redirect(nil, nil, destination, 302) }
            """);

        var redirect = Assert.Single(source.Evidence().Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-http-redirect");
        Assert.Equal("ambiguous", redirect.SymbolResolution?.Confidence);
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var reviews = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive"))["entries"]!.AsArray();
        Assert.Contains(reviews, review => (string?)review?["rule_id"] == redirect.RuleId);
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ResolvesDatabaseFieldsWhenTheDeclarationMovesToAnotherFile(bool split)
    {
        using var source = new TestRepository();
        source.Write("go.mod", "module example.test/books\n");
        const string declaration = "type Store struct { db *pg.DB }\n";
        if (split)
            source.Write("store.go", "package books\nimport pg \"database/sql\"\n" + declaration);
        string imports = split ? "import \"net/http\"\n" : "import (\"net/http\"; pg \"database/sql\")\n";
        const string methods = """
            func (s *Store) Titles(r *http.Request) {
                query := "select title from books where author = $1"
                s.db.Query(query, r.FormValue("author"))
                s.db.Query(r.FormValue("order"))
            }
            """;
        source.Write("queries.go", "package books\n" + imports + (split ? "" : declaration) + methods + "\n");

        var scan = source.Evidence(workers: 2);
        var queries = scan.Evidence.OfType<GoEvidence>().Where(e => e.RuleId == "go-database-query").ToArray();
        Assert.Equal(2, queries.Length);
        Assert.All(queries, query => Assert.Equal("queries.go", query.Location.Path));
        Assert.Contains(queries[0].Context.OperandFacts!, fact => fact.RemainingChecks.Contains(GoDocument.FixedSqlProof));
        Assert.Contains(scan.SecurityPaths!, path => path.SinkEvidenceId == queries[0].Id && path.State == "protected");
        Assert.Contains(scan.SecurityPaths!, path => path.SinkEvidenceId == queries[1].Id && path.State == "direct");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ResolvesHttpFieldsWhenTheDeclarationMovesToAnotherFile(bool split)
    {
        using var source = new TestRepository();
        source.Write("go.mod", "module example.test/books\n");
        const string declaration = "import web \"net/http\"\ntype service struct { request *web.Request; client *web.Client }\n";
        const string calls = """
            type mock struct{}
            func (mock) Do(string) {}
            func (mock) FormValue(string) {}
            func catalogue(s *service, imitation mock) {
                s.request.FormValue("title")
                s.request.URL.Query().Get("category")
                s.client.Do(s.request)
                imitation.Do("ignored")
                imitation.FormValue("ignored")
            }
            """;
        if (split) source.Write("service.go", "package books\n" + declaration);
        source.Write("catalogue.go", "package books\n" + (split ? "" : declaration) + calls + "\n");

        var evidence = source.Evidence(workers: 2).Evidence.OfType<GoEvidence>().ToArray();
        Assert.Equal(["\"title\"", "\"category\""], evidence.Where(e => e.RuleId == "go-http-request-data")
            .Select(e => e.Captures!["name"].Text));
        var outbound = Assert.Single(evidence, e => e.RuleId == "go-outbound-http");
        Assert.Equal("s.request", outbound.Captures!["request"].Text);
        Assert.Equal("catalogue.go", outbound.Location.Path);
    }

    [Fact]
    public void ResolvesNestedStructFieldsInTheirDeclaringPackage()
    {
        using var source = new TestRepository();
        source.Write("go.mod", "module example.test/books\n");
        source.Write("library/store.go", """
            package library
            import pg "database/sql"
            type Container struct { Store *store }
            type store struct { DB *pg.DB }
            """);
        source.Write("catalogue.go", """
            package books
            import shelves "example.test/books/library"
            type store struct { DB other }
            type other struct{}
            func (other) Query(_ string) {}
            func catalogue(container *shelves.Container, local *store) {
                container.Store.DB.Query("select title from books")
                local.DB.Query("select title from books")
            }
            """);

        var query = Assert.Single(source.Evidence().Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-database-query");
        Assert.Equal(7, query.Location.Start.Line);
        Assert.Contains(query.Context.OperandFacts!, fact => fact.RemainingChecks.Contains(GoDocument.FixedSqlProof));
    }

    [Fact]
    public void LeavesConflictingPackageDeclarationsUnresolved()
    {
        using var source = new TestRepository();
        source.Write("go.mod", "module example.test/books\n");
        source.Write("sql.go", "//go:build postgres\n\npackage books\nimport \"database/sql\"\ntype Store struct { db *sql.DB }\n");
        source.Write("memory.go", """
            //go:build !postgres

            package books
            type memory struct{}
            func (memory) Query(_ string) {}
            type Store struct { db memory }
            """);
        source.Write("catalogue.go", """
            package books
            func (s *Store) catalogue() { s.db.Query("select title from books") }
            """);

        Assert.DoesNotContain(source.Evidence().Evidence.OfType<GoEvidence>(), e => e.Capability == "database_query");
    }
}
