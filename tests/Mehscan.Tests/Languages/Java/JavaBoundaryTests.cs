using Mehscan.Testing;

namespace Mehscan.Java.Tests;

public sealed class JavaBoundaryTests
{
    [Fact]
    public void UrlConnectionConsumersKeepOnlyTheProvenDestination()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Page.java", """
            import java.net.*;
            import jakarta.servlet.http.HttpServletRequest;
            class Page {
                void read(HttpServletRequest request) throws Exception {
                    var connection = (HttpURLConnection) URI.create(request.getParameter("page")).toURL().openConnection();
                    connection.setConnectTimeout(5000);
                    connection.getResponseCode();
                    connection.getHeaderField("Content-Type");
                }
                void direct(HttpServletRequest request) throws Exception {
                    new URL(request.getParameter("page")).openStream();
                }
                void shared(HttpURLConnection connection) throws Exception {
                    connection.getOutputStream();
                    connection.getURL();
                }
                void escaped() throws Exception {
                    URLConnection connection = new URL("https://example.test/").openConnection();
                    configure(connection);
                    connection.getInputStream();
                }
                void fixed() throws Exception {
                    new URL("https://example.test/").openConnection(Proxy.NO_PROXY).getInputStream();
                }
                void proxied(Proxy proxy) throws Exception {
                    new URL("https://example.test/").openConnection(proxy).getInputStream();
                }
                void configure(URLConnection connection) {}
                void custom(Lookalike connection) { connection.getOutputStream(); }
                interface Lookalike { Object getOutputStream(); }
            }
            """);

        var report = source.Evidence();
        var sinks = report.Evidence.OfType<JavaEvidence>().Where(e => e.Capability == "outbound_network_request" && e.Kind == "sink").ToArray();
        Assert.Equal(7, sinks.Length);
        Assert.Equal(3, report.SecurityPaths!.Length);
        Assert.All(sinks.Where(e => e.EnclosingSymbol is "read" or "direct"), e =>
            Assert.Equal("request.getParameter(\"page\")", e.Captures!["endpoint"].Text));
        Assert.All(sinks.Where(e => e.RuleId == "java-url-connection-dispatch"), e =>
            Assert.Single(e.RelatedEvidence!));
        Assert.All(sinks.Where(e => e.EnclosingSymbol is "escaped" or "shared"), e =>
            Assert.Equal(["connection"], e.Captures!.Keys));

        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        string?[] value = ReviewBundles.InventoryList(inventory, new(Selection: "value"))["entries"]!.AsArray()
            .Select(item => (string?)item?["symbol"]).ToArray();
        Assert.Contains("proxied", value);
        Assert.DoesNotContain("fixed", value);
        Assert.DoesNotContain("shared", value);
        var deferred = ReviewBundles.InventoryList(inventory, new(Selection: "deferred"))["entries"]!.AsArray();
        Assert.Equal(["escaped", "shared"], deferred.Select(item => (string?)item?["symbol"]).Order());
    }

    [Fact]
    public void ParsedServletRedirectRetainsTheInputThroughUriFormatting()
    {
        using var source = new TestRepository();
        source.Write("Routes.java", """
            import java.net.URI;
            import jakarta.servlet.http.HttpServletRequest;
            import jakarta.servlet.http.HttpServletResponse;
            class Routes {
                void route(HttpServletRequest request, HttpServletResponse response) throws Exception {
                    URI destination = URI.create(request.getParameter("destination"));
                    if (!destination.isAbsolute()) response.sendRedirect(destination.toString());
                }
            }
            """);

        var report = source.Evidence();
        var path = Assert.Single(report.SecurityPaths!);
        Assert.Equal("redirect", path.Capability);
        Assert.Contains(path.Steps, step => step.Symbol == "destination");
        Assert.Empty(path.ProtectionEvidenceIds ?? []);
    }

    [Fact]
    public void ProcessBuilderTracksAllArgumentSlotsAndKeepsExecutableSelectionSeparate()
    {
        using var source = new TestRepository();
        source.Write("Preview.java", """
            import jakarta.servlet.http.HttpServletRequest;
            class Preview {
                ProcessBuilder thumbnail(HttpServletRequest request) {
                    return new ProcessBuilder("image-preview", "label", request.getParameter("title"));
                }
                ProcessBuilder custom(HttpServletRequest request) {
                    return new ProcessBuilder(request.getParameter("program"), "summary");
                }
                ProcessBuilder script(HttpServletRequest request) {
                    return new ProcessBuilder("java", request.getParameter("class"));
                }
            }
            """);

        var report = source.Evidence();
        var sinks = report.Evidence.OfType<JavaEvidence>().Where(e => e.RuleId == "java-process-execution").ToDictionary(e => e.Id);
        var paths = report.SecurityPaths!.ToDictionary(path => sinks[path.SinkEvidenceId].EnclosingSymbol!);
        Assert.Equal(3, paths.Count);
        Assert.Equal("protected", paths["thumbnail"].State);
        Assert.Contains("java_process_argument_behavior_unverified", paths["thumbnail"].UncertaintyReasons!);
        Assert.Equal("direct", paths["custom"].State);
        Assert.Equal("direct", paths["script"].State);
    }

    [Fact]
    public void RepositorySelectorUsesTheBoundModelFieldAndCitesItsDefinition()
    {
        using var source = new TestRepository();
        source.Write("Search.java", """
            package books;
            class Search {
                String title;
                String getTitle() { return title; }
                void setTitle(String value) { title = value; }
                String getDefaultTitle() { return "catalog"; }
            }
            """);
        source.Write("BookRepository.java", """
            package books;
            import org.springframework.data.jpa.repository.JpaRepository;
            class Book {}
            interface BookRepository extends JpaRepository<Book, Long> {
                Book findByTitle(String title);
            }
            """);
        source.Write("Catalog.java", """
            package books;
            import org.springframework.web.bind.annotation.*;
            class Catalog {
                BookRepository books;
                @GetMapping("/search")
                Book search(@ModelAttribute Search search) {
                    return books.findByTitle(search.getTitle());
                }
                @GetMapping("/browse")
                Book browse(@ModelAttribute Search search) {
                    return books.findByTitle(search.getDefaultTitle());
                }
                @GetMapping("/default")
                Book fixed(@ModelAttribute Search search) {
                    search.setTitle("guide");
                    return books.findByTitle(search.getTitle());
                }
            }
            """);

        var report = source.Evidence(workers: 4);
        var path = Assert.Single(report.SecurityPaths!);
        var sink = Assert.Single(report.Evidence.OfType<JavaEvidence>(), item => item.Id == path.SinkEvidenceId);
        Assert.Equal("search", sink.EnclosingSymbol);
        Assert.Equal("Search.java", sink.Captures!["selector_definition"].Location.Path);
        Assert.Equal("BookRepository.java", sink.Captures["repository_definition"].Location.Path);
    }

    [Fact]
    public void SpringMutationReviewRequiresAnOwnedMapping()
    {
        using var source = new TestRepository();
        source.Write("Catalog.java", """
            package books;
            import org.springframework.web.bind.annotation.*;
            class Catalog {
                @DeleteMapping("/books/{id}")
                void delete(@PathVariable String id) { deleteFromIndex(id); }
                void deleteFromIndex(String id) {}
                @GetMapping("/books")
                String browse() { return "index"; }
            }
            """);
        source.Write("Local.java", """
            package custom;
            @interface DeleteMapping { String value(); }
            class Local {
                @DeleteMapping("/custom")
                void delete(String id) {}
            }
            """);

        var markers = source.Reviews()["observation_reviews"]!.AsArray().Where(e =>
            e!["evidence"]!.AsArray().Any(item => (string?)item?["rule_id"] == "framework-authorization-review-marker"));
        var marker = Assert.Single(markers);
        Assert.Contains(marker!["evidence"]!.AsArray(), item => (string?)item?["location"]?["path"] == "Catalog.java");
    }

    [Fact]
    public void JwtClaimsRequireAnEnforcingVerificationOnTheSameToken()
    {
        using var source = new TestRepository();
        source.Write("Identity.java", """
            import com.nimbusds.jwt.SignedJWT;
            import com.nimbusds.jose.JWSVerifier;
            class Identity {
                Object unrelated(String raw, String other, JWSVerifier verifier) throws Exception {
                    SignedJWT signed = SignedJWT.parse(raw);
                    SignedJWT alternate = SignedJWT.parse(other);
                    if (!alternate.verify(verifier)) return null;
                    return signed.getJWTClaimsSet();
                }
                Object ignored(String raw, JWSVerifier verifier) throws Exception {
                    var signed = SignedJWT.parse(raw);
                    signed.verify(verifier);
                    return signed.getJWTClaimsSet();
                }
                Object checkedToken(String raw, JWSVerifier verifier) throws Exception {
                    SignedJWT signed = SignedJWT.parse(raw);
                    if (!signed.verify(verifier)) return null;
                    return signed.getJWTClaimsSet();
                }
            }
            """);

        var unresolved = source.Evidence().Evidence.OfType<JavaEvidence>()
            .Where(e => e.RuleId == "java-nimbus-claims-without-verification").Select(e => e.EnclosingSymbol).ToArray();
        Assert.Equal(["unrelated", "ignored"], unresolved);
    }

    [Fact]
    public void QueryExecutionRequiresAConsumerOfTheConstructedQuery()
    {
        using var source = new TestRepository();
        source.Write("Catalog.java", """
            import jakarta.persistence.EntityManager;
            import java.sql.Connection;
            class Catalog {
                Object find(EntityManager db, String title) {
                    var query = db.createQuery("from Book where title = :title").setParameter("title", title);
                    return query.setMaxResults(1).getSingleResult();
                }
                void bind(EntityManager db, String title) {
                    db.createQuery("from Book where title = :title").setParameter("title", title);
                }
                void unrelated(Connection db) throws Exception {
                    var query = db.prepareStatement("select title from Book");
                    query.executeQuery("select title from Journal");
                }
            }
            """);

        var queries = source.Evidence().Evidence.OfType<JavaEvidence>().Where(e =>
            e.RuleId == "java-typed-persistence-query" || e is { RuleId: "java-database-query" } && e.Tags.Contains("query-construction:sql-builder"))
            .ToDictionary(e => e.EnclosingSymbol!);
        Assert.Equal(3, queries.Count);
        Assert.True(queries["find"].Captures!.ContainsKey("query_execution"));
        Assert.Contains("query-consumer:unresolved", queries["bind"].Tags);
        Assert.Contains("query-consumer:unresolved", queries["unrelated"].Tags);
    }
}
