using Mehscan.Testing;

namespace Mehscan.Go.Tests;

public sealed class GoBoundaryTests
{
    [Fact]
    public void RecognizesOttoReceiversWithoutMatchingUnrelatedRunMethods()
    {
        using var source = new TestRepository();
        source.Write("scripts.go", """
            package books
            import scripts "github.com/robertkrimen/otto"
            type local struct{}
            func (local) Run(string) {}
            func evaluate(vm *scripts.Otto, other local) {
                vm.Run("1 + 1")
                scripts.New().Run("2 + 2")
                other.Run("3 + 3")
            }
            """);

        var code = source.Evidence().Evidence.OfType<GoEvidence>().Where(e => e.RuleId == "go-extended-dynamic-expression")
            .Select(e => e.Captures!["code"].Text);
        Assert.Equal(["\"1 + 1\"", "\"2 + 2\""], code);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("helper.save(testStore{}, \"example\")")]
    [InlineData("other.save(testStore{}, \"example\")")]
    [InlineData("callback := helper.save; callback(testStore{}, \"example\")")]
    public void ResolvesXormInterfaceOnlyThroughCompatibleDirectCallers(string? otherCall)
    {
        using var source = new TestRepository();
        source.Write("contract.go", """
            package books
            import "database/sql"
            type Executor interface { Exec(...any) (sql.Result, error) }
            func store(db Executor, title string) {
                db.Exec("update books set title = ?", title)
            }
            type shelf struct{}
            type catalogue struct{}
            func (catalogue) open() (*shelf, error) { return &shelf{}, nil }
            func (*shelf) save(db Executor, title string) { store(db, title) }
            """);
        source.Write("caller.go", """
            package books
            import orm "xorm.io/xorm"
            func update(c catalogue, engine *orm.Engine, session *orm.Session) {
                helper, _ := c.open()
                helper.save(engine, "new title")
                store(session, "another title")
            }
            func forward(other interface { save(Executor, string) }, session *orm.Session) {
                other.save(session, "updated title")
            }
            """);
        if (otherCall != null)
            source.Write("alternative.go", $$"""
                package books
                import "database/sql"
                type testStore struct{}
                func (testStore) Exec(...any) (sql.Result, error) { return nil, nil }
                func updateAlternative(c catalogue, other interface { save(Executor, string) }) {
                    helper, _ := c.open()
                    _ = helper
                    {{otherCall}}
                }
                """);

        var scan = source.Evidence();
        var xorm = scan.Evidence.OfType<GoEvidence>().Where(e => e.RuleId == "go-xorm-query");
        if (otherCall != null)
        {
            Assert.Empty(xorm);
            return;
        }
        var operation = Assert.Single(xorm);
        Assert.Contains("xorm-interface-receiver", operation.Tags);
        Assert.Equal("title", operation.Captures!["parameters"].Text);
        Assert.Contains(operation.Context.OperandFacts!, fact => fact.RemainingChecks.Contains(GoDocument.FixedSqlProof));
    }

    [Fact]
    public void SummarizesTheActualQueryOperandAcrossPackages()
    {
        using var source = new TestRepository();
        source.Write("go.mod", "module example.test/books\n");
        source.Write("library/store.go", """
            package library
            import ("fmt"; "gorm.io/gorm")
            type Store struct { *gorm.DB }
            func (s *Store) FromFilter(filter string) { s.Where(filter) }
            func (s *Store) ByTitle(title string) {
                _ = fmt.Sprintf("Looking up %s", title)
                s.Where("title = ?", title)
            }
            """);
        source.Write("route.go", """
            package books
            import ("net/http"; "example.test/books/library")
            func catalogue(s *library.Store, r *http.Request) {
                s.FromFilter(r.FormValue("filter"))
                s.ByTitle(r.FormValue("title"))
            }
            """);

        var scan = source.Evidence();
        var evidence = scan.Evidence.OfType<GoEvidence>().ToArray();
        var query = Assert.Single(evidence, e => e.RuleId == "go-sql-parameter-query-summary");
        Assert.Equal("r.FormValue(\"filter\")", query.Captures!["query"].Text);
        var bound = Assert.Single(evidence, e => e.RuleId == "go-sql-parameterization-summary-control");
        Assert.Equal("r.FormValue(\"title\")", bound.Captures!["bound_input"].Text);
        Assert.Contains(scan.SecurityPaths!, path => path.SinkEvidenceId == query.Id);
    }
}
