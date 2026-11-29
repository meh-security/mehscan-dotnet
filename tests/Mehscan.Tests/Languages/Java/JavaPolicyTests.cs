using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Java.Tests;

public sealed class JavaPolicyTests
{
    [Fact]
    public void InventoryDefersUnresolvedSqlAndRetainsFixedSqlAsEvidence()
    {
        using var source = new TestRepository();
        source.Write("BookQueries.java", """
            package books;
            import java.sql.Statement;
            class BookQueries {
                void fixed(Statement library) throws Exception { library.executeQuery("select id from books"); }
                void deferred(Statement library, String query) throws Exception { library.executeQuery(query); }
            }
            """);

        using var artifacts = new TestRepository();
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var evidence = source.Evidence().Evidence.OfType<JavaEvidence>().Where(e => e.RuleId == "java-database-query").ToArray();
        Assert.Equal(2, evidence.Length);
        var value = ReviewBundles.InventoryList(inventory, new(Selection: "value"));
        var deferred = ReviewBundles.InventoryList(inventory, new(Selection: "deferred"));
        Assert.DoesNotContain(value["entries"]!.AsArray(), entry => (string?)entry?["rule_id"] == "java-database-query");
        Assert.Equal("deferred", (string?)Assert.Single(deferred["entries"]!.AsArray())?["symbol"]);
    }

    [Fact]
    public void ComprehensiveKeepsAdjacentQuerySitesAndGroupsAProvenSharedInitializer()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Catalog.java", """
            import jakarta.servlet.http.HttpServletRequest;
            import java.sql.Statement;
            class Catalog {
                void browse(HttpServletRequest request, Statement first, Statement second, Statement third, ReportQueries provider, boolean compact) throws Exception {
                    first.executeQuery(request.getParameter("query"));
                    String prepared = compact ? provider.compact() : "select title from books";
                    second.executeQuery(prepared);
                    third.executeQuery(prepared);
                    second.executeQuery("select title from books");
                }
                interface ReportQueries { String compact(); }
            }
            """);
        source.Write("notes.rs", "// Included for source discovery only.");
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);

        JsonObject List(string selection, string? grouping = null)
        {
            return ReviewBundles.InventoryList(inventory, new(Selection: selection, Grouping: grouping, Cwe: "CWE-89"));
        }
        var value = Assert.Single(List("value")["entries"]!.AsArray())!;
        Assert.Equal("path", (string?)value["review_kind"]);
        var deferred = List("deferred")["entries"]!.AsArray();
        Assert.Equal([7UL, 8UL], deferred.Select(e => (ulong)e!["line"]!));
        Assert.All(deferred, e => Assert.Equal("sdk_query_operand_research", (string?)e?["value_hint"]?["reason"]));
        var ids = deferred.Select(e => (string)e!["review_id"]!).ToHashSet(StringComparer.Ordinal);
        Assert.Equal(2, ids.Count);
        var contract = Assert.Single(List("deferred", "contract")["groups"]!.AsArray())!;
        Assert.Equal("bound_producer", (string?)contract["kind"]);
        Assert.True(ids.SetEquals(contract["review_ids"]!.AsArray().Select(e => (string)e!)));
        var implementation = Assert.Single(List("deferred", "implementation")["groups"]!.AsArray())!;
        Assert.Equal("callable_range", (string?)implementation["grouping_basis"]);
        Assert.True(ids.SetEquals(implementation["review_ids"]!.AsArray().Select(e => (string)e!)));

        JsonObject Plan(string policy) => ReviewBundles.StateTemplate("state-plan-template", new()
        {
            ["--source-root"] = source.Root, ["--inventory"] = inventory, ["--policy"] = policy, ["--selection"] = "policy"
        });
        Assert.True(ids.SetEquals(Plan("value")["deferred_review_ids"]!.AsObject().Select(e => e.Key)));
        var comprehensive = Plan("comprehensive")["selected_review_ids"]!.AsArray();
        Assert.True(ids.Append((string)value["review_id"]!).ToHashSet(StringComparer.Ordinal)
            .SetEquals(comprehensive.Select(e => (string)e!)));
        var packets = source.Reviews()["observation_reviews"]!.AsArray().Where(e => ids.Contains((string)e!["id"]!)).ToArray();
        Assert.Equal(2, packets.Length);
        Assert.All(packets, e => Assert.Contains(e!["facts"]!.AsArray(), fact => (string?)fact?["role"] == "query_producer_context"));
    }

    [Fact]
    public void AnUnrelatedNestedLookalikeDoesNotHideAnSdkImport()
    {
        using var repo = new TestRepository();
        repo.Write("Unrelated.java", """
            package sample;
            class Unrelated { static class Files {} }
            """);
        repo.Write("BookFiles.java", """
            package sample;
            import java.nio.file.Files;
            import java.nio.file.Path;
            class BookFiles {
                String read(Path file) throws Exception { return Files.readString(file); }
                static class Custom {
                    static class Files { static String readString(Path file) { return ""; } }
                    String readCustom(Path file) { return Files.readString(file); }
                }
            }
            """);
        var item = Assert.Single(repo.Evidence().Evidence.OfType<JavaEvidence>(), e => e.RuleId == "java-filesystem-read");
        Assert.Equal("read", item.EnclosingSymbol);
        Assert.Equal("java.nio.file.Files.readString", item.SymbolResolution!.Canonical);
    }

    [Fact]
    public void ArchiveContainmentAppliesToTheCheckedDestination()
    {
        using var repo = new TestRepository();
        repo.Write("Extraction.java", """
            import java.nio.file.Files;
            import java.nio.file.Path;
            import java.util.zip.ZipEntry;
            import java.util.zip.ZipInputStream;
            class Extraction {
                void unpack(Path base, ZipEntry entry, ZipInputStream stream) throws Exception {
                    Path destination = base.resolve(entry.getName()).normalize();
                    if (!destination.startsWith(base)) return;
                    Files.copy(stream, destination);
                }
            }
            """);
        var path = Assert.Single(repo.Evidence().SecurityPaths!);
        Assert.Equal("protected", path.State);
        Assert.Single(path.ProtectionEvidenceIds!);
    }

    [Fact]
    public void SpringSecurityDslRequiresItsOwnConfigurerReceiver()
    {
        using var repo = new TestRepository();
        repo.Write("BookSecurity.java", """
            import org.springframework.security.config.annotation.web.builders.HttpSecurity;
            class BookSecurity {
                void configure(HttpSecurity http, Custom custom) throws Exception {
                    http.authorizeHttpRequests(rules -> rules.anyRequest().authenticated());
                    custom.anyRequest().authenticated();
                }
                static class Custom {
                    Custom anyRequest() { return this; }
                    void authenticated() {}
                }
            }
            """);
        var configured = Assert.Single(repo.Evidence().Evidence.OfType<JavaEvidence>(), e => e.RuleId == "java-spring-security-route-policy");
        Assert.Equal("*", configured.Captures!["route"].Text);
        Assert.Equal("authenticated", configured.Captures["policy"].Text);
    }

    [Fact]
    public void FluentSpringSecurityRetainsChainScopeAndLaterControls()
    {
        using var repo = new TestRepository();
        repo.Write("BookSecurity.java", """
            import org.springframework.security.config.annotation.web.builders.HttpSecurity;
            import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
            import org.springframework.security.config.http.SessionCreationPolicy;
            class BookSecurity {
                void documentation(HttpSecurity http) throws Exception {
                    http.securityMatcher("/**").securityMatcher("/docs/**", "/catalog.json")
                        .authorizeHttpRequests(rules -> rules.anyRequest().permitAll())
                        .csrf(AbstractHttpConfigurer::disable)
                        .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
                }
                void publicSite(HttpSecurity http) throws Exception {
                    http.authorizeHttpRequests(rules -> rules.anyRequest().permitAll());
                }
            }
            """);

        var evidence = repo.Evidence().Evidence.OfType<JavaEvidence>().ToArray();
        var scoped = Assert.Single(evidence, e => e.RuleId == "java-spring-security-route-policy");
        Assert.Equal("documentation", scoped.EnclosingSymbol);
        Assert.Contains("/docs/**", scoped.Captures!["chain_matcher"].Text);
        Assert.Equal("publicSite", Assert.Single(evidence, e => e.RuleId == "java-spring-security-broad-permit-all").EnclosingSymbol);
        Assert.Equal("documentation", Assert.Single(evidence, e => e.RuleId == "java-spring-csrf-disabled-review").EnclosingSymbol);
        Assert.Equal("documentation", Assert.Single(evidence, e => e.RuleId == "java-spring-stateless-session-control").EnclosingSymbol);
    }

    [Fact]
    public void XmlControlBindsToTheSameFactory()
    {
        using var repo = new TestRepository();
        repo.Write("BookImport.java", """
            import java.io.InputStream;
            import javax.xml.parsers.DocumentBuilderFactory;
            class BookImport {
                void read(InputStream input) throws Exception {
                    var hardened = DocumentBuilderFactory.newInstance();
                    hardened.setExpandEntityReferences(false);
                    var second = DocumentBuilderFactory.newInstance();
                    hardened.newDocumentBuilder().parse(input);
                    second.newDocumentBuilder().parse(input);
                }
            }
            """);
        var items = repo.Evidence().Evidence.OfType<JavaEvidence>().ToArray();
        Assert.Equal(2, items.Count(e => e.RuleId == "java-xml-parser-input"));
        Assert.Contains(items, e => e.RuleId == "java-xml-external-access-restriction-control");
        var open = Assert.Single(items, e => e.RuleId == "java-xml-external-access-policy-not-observed");
        Assert.Equal(9, open.Location.Start.Line);
    }
}
