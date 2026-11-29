using Mehscan.Testing;

namespace Mehscan.Go.Tests;

public sealed class GoOrmTests
{
    [Fact]
    public void ResolvesGormThroughAnEmbeddedTypeFromAnotherPackage()
    {
        using var source = new TestRepository();
        source.Write("go.mod", "module example.test/books\n");
        source.Write("storage/model.go", """
            package storage
            import orm "gorm.io/gorm"
            type Base struct { *orm.DB }
            type Catalog struct { Base }
            """);
        source.Write("search.go", """
            package books
            import ("net/http"; data "example.test/books/storage")
            func search(db *data.Catalog, req *http.Request) {
                db.WithContext(req.Context()).Order(req.FormValue("order"))
                db.Base.DB.Where("title = ?", req.FormValue("title"))
            }
            """);

        var scan = source.Evidence(workers: 4);
        var calls = scan.Evidence.OfType<GoEvidence>().Where(e => e.RuleId == "go-gorm-query").ToArray();
        Assert.Equal(2, calls.Length);
        Assert.Equal("req.FormValue(\"order\")", calls[0].Captures!["query"].Text);
        Assert.Equal("req.FormValue(\"title\")", calls[1].Captures!["parameters"].Text);
        Assert.Contains(calls[1].Context.OperandFacts!, f => f.RemainingChecks.Contains(GoDocument.FixedSqlProof));
        Assert.Contains(scan.SecurityPaths!, path => path.SinkEvidenceId == calls[0].Id && path.State == "direct");
        Assert.Contains(scan.SecurityPaths!, path => path.SinkEvidenceId == calls[1].Id && path.State == "protected");
    }

    [Fact]
    public void HonorsShadowsAndOnlyPromotesAUniqueNearestMethod()
    {
        using var source = new TestRepository();
        source.Write("types.go", """
            package books
            import "gorm.io/gorm"
            type Left struct { *gorm.DB }
            type Right struct { *gorm.DB }
            type Ambiguous struct { Left; Right }
            type Named struct { DB *gorm.DB }
            type Own struct { *gorm.DB }
            type FunctionField struct { *gorm.DB; Where func(string) }
            type Near struct { *gorm.DB; Left }
            type Other struct{}
            type Outer struct { Other; Left }
            type Unknown struct { *missing.Provider; Left }
            """);
        source.Write("service.go", """
            package books
            func (Own) Where(string) {}
            func (Other) Where(string) {}
            func search(a *Ambiguous, n *Named, o *Own, f *FunctionField, near *Near, outer *Outer, unknown *Unknown) {
                a.Where("ambiguous")
                n.Where("named")
                o.Where("override")
                f.Where("function field")
                outer.Where("nearer local method")
                unknown.Where("unknown method set")
                near.Where("title is not null")
            }
            """);

        var query = Assert.Single(source.Evidence().Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-gorm-query");
        Assert.Equal("\"title is not null\"", query.Captures!["query"].Text);
    }

    [Fact]
    public void SeparatesXormQueriesAndBoundValuesAcrossEngineAndSession()
    {
        using var source = new TestRepository();
        source.Write("engine.go", """
            package books
            import legacy "xorm.io/xorm"
            var engine *legacy.Engine
            """);
        source.Write("search.go", """
            package books
            import "net/http"
            type webContext struct{}
            func (webContext) Query(key string) string { return key }
            func search(r *http.Request, c webContext) {
                session := engine.NewSession()
                session.Exec("update books set title = ? where id = ?", r.FormValue("title"), 7)
                session.Table("books").Join("LEFT", "editions", r.FormValue("condition"))
                c.Query("title")
            }
            """);

        var scan = source.Evidence();
        var calls = scan.Evidence.OfType<GoEvidence>().Where(e => e.RuleId == "go-xorm-query").ToArray();
        Assert.Equal(3, calls.Length);
        var exec = Assert.Single(calls, e => e.Tags.Contains("Exec"));
        Assert.Equal("r.FormValue(\"title\")", exec.Captures!["parameters"].Text);
        Assert.Equal("7", exec.Captures["bound_argument_1"].Text);
        Assert.Contains(exec.Context.OperandFacts!, f => f.RemainingChecks.Contains(GoDocument.FixedSqlProof));
        var join = Assert.Single(calls, e => e.Tags.Contains("Join"));
        Assert.Equal("r.FormValue(\"condition\")", join.Captures!["query"].Text);
        Assert.Contains(scan.SecurityPaths!, path => path.SinkEvidenceId == exec.Id && path.State == "protected");
        Assert.Contains(scan.SecurityPaths!, path => path.SinkEvidenceId == join.Id && path.State == "direct");
        Assert.DoesNotContain(scan.Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-database-query");
    }

    [Fact]
    public void PromotesSupportedMethodsOutsideDatabaseChecks()
    {
        using var source = new TestRepository();
        source.Write("request.go", "package books\nimport \"net/http\"\ntype Request struct { *http.Request }\n");
        source.Write("use.go", "package books\nfunc use(r *Request) string { return r.FormValue(\"title\") }\n");

        var input = Assert.Single(source.Evidence().Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-http-request-data");
        Assert.Equal("\"title\"", input.Captures!["name"].Text);
    }

    [Fact]
    public void ReassignedFluentQueryKeepsItsTypeAndUsesTheCurrentOperand()
    {
        using var source = new TestRepository();
        source.Write("store.go", """
            package books
            import "gorm.io/gorm"
            type Store struct { *gorm.DB }
            """);
        source.Write("query.go", """
            package books
            import "net/http"
            func search(db *Store, r *http.Request, filter bool) {
                rows := db.WithContext(r.Context())
                if filter { rows = rows.Where("published = ?", true) }
                order := "title"
                order = r.FormValue("order")
                rows.Order(order)
            }
            """);

        var scan = source.Evidence();
        var order = Assert.Single(scan.Evidence.OfType<GoEvidence>(), e => e.RuleId == "go-gorm-query" && e.Tags.Contains("Order"));
        Assert.Equal("order", order.Captures!["query"].Text);
        Assert.DoesNotContain(order.Context.OperandFacts!, f => f.RemainingChecks.Contains(GoDocument.FixedSqlProof));
        Assert.Contains(GoDocument.SqlResearchTag, order.Tags);
    }
}
