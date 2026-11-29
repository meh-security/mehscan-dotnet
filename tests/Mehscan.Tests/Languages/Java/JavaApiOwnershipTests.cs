using Mehscan.Testing;

namespace Mehscan.Java.Tests;

public sealed class JavaApiOwnershipTests
{
    [Fact]
    public void JaxRsMutationAdmissionRequiresAnOwnedResourceAndHttpMethod()
    {
        using var source = new TestRepository();
        source.Write("Books.java", """
            package books;
            import jakarta.ws.rs.*;
            @Path("/books")
            public class Books {
                @DELETE @Path("/{id}") public void remove() { removeFromCatalog(); }
                @GET public void browse() { findOrCreateView(); }
                @POST public void preview() { renderPreview(); }
                @POST public void ingest() { importArchive(); }
                @DELETE private void deleteInternal() { removeFromCatalog(); }
            }
            class Internal {
                @DELETE public void deleteJob() { removeJob(); }
            }
            """);
        source.Write("Legacy.java", """
            package legacy;
            @javax.ws.rs.Path("/volumes")
            public class Legacy {
                @javax.ws.rs.PATCH public void edit() { applyChanges(); }
            }
            """);
        source.Write("Custom.java", """
            package custom;
            import jakarta.ws.rs.Path;
            @interface DELETE {}
            @Path("/custom")
            public class Custom {
                @DELETE public void delete() { deleteItem(); }
            }
            """);

        var entries = source.Evidence().Evidence.OfType<JavaEvidence>().Where(e => e.RuleId == JavaDocument.JaxRsEntrypoint).ToArray();
        Assert.Equal(5, entries.Length);
        var remove = Assert.Single(entries, e => e.EnclosingSymbol == "remove");
        Assert.Equal("\"/books\"", remove.Captures!["resource_path"].Text);
        Assert.Equal("\"/{id}\"", remove.Captures["route"].Text);
        var markers = source.Reviews()["observation_reviews"]!.AsArray().SelectMany(item => item!["evidence"]!.AsArray())
            .Where(e => (string?)e?["rule_id"] == "framework-authorization-review-marker");
        Assert.Equal(["edit", "ingest", "remove"], markers.Select(e => (string?)e?["enclosing_symbol"]).Order());
    }

    [Fact]
    public void ServletSourcesResolveCrossFileWrappersAndTypedCallbacks()
    {
        using var source = new TestRepository();
        source.Write("base/RequestBase.java", """
            package base;
            import jakarta.servlet.http.*;
            public abstract class RequestBase extends HttpServletRequestWrapper {}
            """);
        source.Write("books/BookRequest.java", """
            package books;
            import base.RequestBase;
            public abstract class BookRequest extends RequestBase {}
            """);
        source.Write("books/Details.java", """
            package books;
            import jakarta.servlet.http.HttpServletRequest;
            import org.springframework.security.authentication.AuthenticationDetailsSource;
            import java.util.function.Function;
            class Details {
                String wrapped(BookRequest request) { return request.getPathInfo(); }
                AuthenticationDetailsSource<HttpServletRequest, String> details() {
                    return (request) -> request.getParameter("label");
                }
                Function<Custom, String> custom() { return request -> request.getParameter("label"); }
                interface Custom { String getParameter(String name); }
            }
            """);
        source.Write("custom/HttpServletRequestWrapper.java", """
            package custom;
            class HttpServletRequestWrapper { String getPathInfo() { return ""; } }
            """);
        source.Write("custom/CustomRequest.java", """
            package custom;
            import jakarta.servlet.http.*;
            class CustomRequest extends HttpServletRequestWrapper {
                String unrelated(CustomRequest request) { return request.getPathInfo(); }
            }
            """);
        var reads = source.Evidence(workers: 4).Evidence.OfType<JavaEvidence>().Where(e => e.RuleId == "java-http-request-data").ToArray();
        Assert.Equal(["details", "wrapped"], reads.Select(e => e.EnclosingSymbol).Order());
        Assert.Equal("\"label\"", Assert.Single(reads, e => e.EnclosingSymbol == "details").Captures!["name"].Text);
    }

    [Fact]
    public void EntityDeletesRequireABoundSpringDataRepository()
    {
        using var source = new TestRepository();
        source.Write("BookRepository.java", """
            package books;
            import org.springframework.data.jpa.repository.JpaRepository;
            interface BookRepository extends JpaRepository<Book, Long> {}
            record Book(long id) {}
            """);
        source.Write("Service.java", """
            package books;
            class Service {
                BookRepository books;
                void remove(Book book, Index index) {
                    index.delete(book);
                    books.delete(book);
                }
                interface Index { void delete(Book book); }
            }
            """);

        var deletion = Assert.Single(source.Evidence().Evidence.OfType<JavaEvidence>(), e => e.RuleId == "java-spring-data-resource-access");
        Assert.Equal("book", deletion.Captures!["filter"].Text);
        Assert.Equal("BookRepository.java", deletion.Captures["repository_definition"].Location.Path);
    }

    [Fact]
    public void RepositoryParametersMatchTextBlockAndConstantQuerySlots()
    {
        using var source = new TestRepository();
        source.Write("BookRepository.java", """"
            import org.springframework.data.jpa.repository.Query;
            import org.springframework.data.repository.query.Param;
            interface BookRepository {
                String BOOKS = "select b from Book b";
                @Query(BOOKS + " where b.owner = :owner")
                Object byOwner(@Param("owner") String owner);
                @Query("""
                    select b from Book b where b.title = :title
                    """)
                Object byTitle(@Param("title") String title);
                @Query("""
                    select b from Book b where b.title = ':title'
                    """)
                Object missingBinding(@Param("title") String title);
            }
            """");

        var controls = source.Evidence().Evidence.OfType<JavaEvidence>().Where(e => e.RuleId == "java-spring-data-named-parameter-control");
        Assert.Equal(["byOwner", "byTitle"], controls.Select(e => e.EnclosingSymbol));
    }

    [Fact]
    public void LombokLoggingRequiresAnOwnedGeneratedField()
    {
        using var source = new TestRepository();
        source.Write("Audit.java", """
            import lombok.extern.slf4j.Slf4j;
            @Slf4j class Audit {
                static final String LABEL = "Title: ";
                void rendered(String message) { log.info(message); }
                void parameterized(String title) { log.info(LABEL + "{}", title); }
                void masked(String password) { log.info("Configured: {}", password == null ? "" : "****"); }
                void hidden(String message, Fake log) { log.info(message); }
                static class Nested { void unrelated(String message) { log.info(message); } }
                interface Fake { void info(String message); }
            }
            """);
        var evidence = source.Evidence().Evidence.OfType<JavaEvidence>().ToArray();
        var rendered = Assert.Single(evidence, e => e.RuleId == "java-rendered-log-message");
        Assert.Equal("rendered", rendered.EnclosingSymbol);
        Assert.DoesNotContain(evidence, e => e.RuleId == "java-sensitive-value-logging-review");
    }

    [Fact]
    public void OkHttpFluentBuilderLinksTheVerifierWithoutAnExtraReview()
    {
        using var source = new TestRepository();
        source.Write("Client.java", """
            import okhttp3.OkHttpClient;
            import javax.net.ssl.HostnameVerifier;
            class Client {
                void configure() {
                    var builder = new OkHttpClient.Builder().connectTimeout(timeout).readTimeout(timeout).writeTimeout(timeout);
                    HostnameVerifier predicate = (name, session) -> true;
                    builder.hostnameVerifier(predicate);
                }
                void unrelated(OtherBuilder builder, HostnameVerifier predicate) { builder.hostnameVerifier(predicate); }
                interface OtherBuilder { void hostnameVerifier(HostnameVerifier predicate); }
            }
            """);

        var evidence = source.Evidence().Evidence.OfType<JavaEvidence>().ToArray();
        var attachment = Assert.Single(evidence, e => e.RuleId == "java-tls-hostname-verifier");
        var policy = Assert.Single(evidence, e => e.RuleId == "java-hostname-verifier-always-accepts");
        Assert.Equal("resource", attachment.Kind);
        Assert.Equal(policy.Id, Assert.Single(attachment.RelatedEvidence!));
        var review = Assert.Single(source.Reviews()["observation_reviews"]!.AsArray());
        Assert.Equal(policy.Id, (string?)Assert.Single(review!["anchor_evidence_ids"]!.AsArray()));
        Assert.Contains(review["evidence"]!.AsArray(), item => (string?)item?["id"] == attachment.Id);
    }
}
