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
        var value = ReviewBundles.InventoryList(inventory, new() { ["--selection"] = "value" });
        var deferred = ReviewBundles.InventoryList(inventory, new() { ["--selection"] = "deferred" });
        Assert.DoesNotContain(value["entries"]!.AsArray(), entry => (string?)entry?["rule_id"] == "java-database-query");
        Assert.Equal("deferred", (string?)Assert.Single(deferred["entries"]!.AsArray())?["symbol"]);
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
