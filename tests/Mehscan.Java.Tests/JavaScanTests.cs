using AstGrep;
using Mehscan.Testing;

namespace Mehscan.Java.Tests;

public sealed class JavaScanTests
{
    [Fact]
    public void ServletAndJdbcCarryAQueryAliasButKeepFixedBindingsSeparate()
    {
        using var repo = new TestRepository();
        repo.Write("Catalog.java", """
            package sample;
            import jakarta.servlet.http.HttpServletRequest;
            import java.sql.Connection;
            import java.sql.Statement;
            class Catalog {
                void example(HttpServletRequest request, Statement statement, Connection connection) throws Exception {
                    String query = request.getParameter("query");
                    String alias = "select id from books order by " + query;
                    statement.executeQuery(alias);
                    var prepared = connection.prepareStatement("select id from books where title = ?");
                    prepared.setString(1, request.getParameter("title"));
                    prepared.executeQuery();
                }
            }
            """);

        var report = repo.Evidence();
        var observations = report.Evidence.OfType<JavaEvidence>().ToArray();
        var path = Assert.Single(report.SecurityPaths!);
        Assert.Equal("propagated", path.State);
        Assert.Contains(path.Steps, step => step.Symbol == "alias");
        var sink = Assert.Single(observations, e => e.Id == path.SinkEvidenceId);
        Assert.Equal("java-database-query", sink.RuleId);
        Assert.Equal("alias", sink.Captures!["query"].Text);
        Assert.Contains(observations, e => e.RuleId == "java-sql-parameterization" && e.Captures?.ContainsKey("value") == true);
        Assert.Equal("scanned", Assert.Single(report.Coverage).Status);

        using var artifacts = new TestRepository();
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(repo.Root, inventory, false, null, null, null, out _);
        var value = ReviewBundles.InventoryList(inventory, new() { ["--selection"] = "value" });
        Assert.Contains(value["entries"]!.AsArray(), e => (string?)e?["rule_id"] == sink.RuleId && (string?)e?["review_kind"] == "path");
    }

    [Fact]
    public void SpringAnnotationLookalikesAndShadowedSdkNamesAreExcluded()
    {
        using var repo = new TestRepository();
        repo.Write("Catalog.java", """
            package sample;
            import org.springframework.web.bind.annotation.*;
            import java.sql.*;
            @interface GetMapping {}
            @interface RequestParam {}
            class Statement { void executeQuery(String query) {} }
            class Catalog {
                @GetMapping void show(@RequestParam String category, Statement statement) {
                    statement.executeQuery(category);
                }
            }
            """);

        var report = repo.Evidence();
        Assert.DoesNotContain(report.Evidence.OfType<JavaEvidence>(), e => e.RuleId is "java-spring-mvc-parameter-source" or "java-database-query");
        Assert.Empty(report.SecurityPaths ?? []);
    }

    [Fact]
    public void SpringControllerToRepositoryHandoffRequiresOneImplementation()
    {
        using var repo = new TestRepository();
        repo.Write("BookController.java", """
            package sample;
            import org.springframework.web.bind.annotation.*;
            class BookController {
                BookService service;
                @GetMapping("/books/{id}")
                Object show(@PathVariable String id) { return service.find(id); }
            }
            """);
        repo.Write("BookService.java", """
            package sample;
            interface BookService { Object find(String id); }
            """);
        repo.Write("JdbcBookService.java", """
            package sample;
            class JdbcBookService implements BookService {
                BookRepository repository;
                public Object find(String id) { return repository.findById(id); }
            }
            """);
        repo.Write("BookRepository.java", """
            package sample;
            import org.springframework.data.jpa.repository.JpaRepository;
            interface BookRepository extends JpaRepository<Book, String> {}
            record Book(String id) {}
            """);

        var report = repo.Evidence(workers: 2);
        var source = Assert.Single(report.Evidence.OfType<JavaEvidence>(), e => e.RuleId == "java-spring-controller-service-parameter-source");
        var flow = Assert.Single(report.SecurityPaths!, p => p.SourceEvidenceId == source.Id);
        Assert.Contains(flow.Steps, step => step.Location.Path == "BookController.java");
        Assert.Equal("JdbcBookService.java", flow.Steps[^1].Location.Path);

        repo.Write("SecondBookService.java", """
            package sample;
            class SecondBookService implements BookService {
                public Object find(String id) { return null; }
            }
            """);
        Assert.DoesNotContain(repo.Evidence(workers: 2).Evidence.OfType<JavaEvidence>(), e => e.RuleId == source.RuleId);
    }

    [Fact]
    public void JavaParserAndAstGrepShareRecoveredSourceRanges()
    {
        var tree = new SyntaxTree(Language.Java, """
            class Example {
                int missing = ;
                void log() { audit("café"); }
            }
            """u8.ToArray());
        Assert.True(tree[0].HasError);
        var matches = new Pattern(Language.Java, "audit($LABEL)").ForTree(tree);
        using var found = matches.FindAll().GetEnumerator();
        Assert.True(found.MoveNext());
        var capture = Assert.IsType<CaptureRange>(matches.Capture("LABEL"));
        Assert.Equal("\"café\"", System.Text.Encoding.UTF8.GetString(tree.Source[capture.Start..capture.End]));
        Assert.False(found.MoveNext());
    }

    [Fact]
    public void LocalPathReassignmentDoesNotReuseAnEarlierRequestSource()
    {
        using var repo = new TestRepository();
        repo.Write("BookFiles.java", """
            import java.nio.file.Files;
            import java.nio.file.Path;
            import jakarta.servlet.http.HttpServletRequest;
            class BookFiles {
                String read(HttpServletRequest request) throws Exception {
                    String name = request.getParameter("name");
                    name = "index.txt";
                    return Files.readString(Path.of(name));
                }
            }
            """);
        var report = repo.Evidence();
        Assert.Contains(report.Evidence.OfType<JavaEvidence>(), e => e.RuleId == "java-filesystem-read");
        Assert.Empty(report.SecurityPaths ?? []);
    }

    [Fact]
    public void TypedHtmlEncoderAppliesOnlyToTheValueItWraps()
    {
        using var repo = new TestRepository();
        repo.Write("BookPages.java", """
            import jakarta.servlet.http.HttpServletResponse;
            import org.springframework.web.bind.annotation.*;
            import org.owasp.encoder.Encode;
            class BookPages {
                @GetMapping("/books")
                void show(@RequestParam String title, HttpServletResponse response) throws Exception {
                    response.setContentType("text/html;charset=UTF-8");
                    response.getWriter().write(Encode.forHtml(title));
                    response.getWriter().write(title);
                }
            }
            """);
        var report = repo.Evidence();
        Assert.Equal(2, report.SecurityPaths!.Length);
        var protectedPath = Assert.Single(report.SecurityPaths, p => p.State == "protected");
        Assert.Single(protectedPath.ProtectionEvidenceIds!);
        Assert.Contains(report.SecurityPaths, p => p.State == "propagated" && p.ProtectionEvidenceIds == null);
    }
}
