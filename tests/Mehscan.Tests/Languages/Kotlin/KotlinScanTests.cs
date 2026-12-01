using Mehscan.Testing;

namespace Mehscan.Kotlin.Tests;

public sealed class KotlinScanTests
{
    [Fact]
    public void SpringInputKeepsSqlTextSeparateFromParameterValuesAndUnknownReceivers()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Catalog.kt", """
            import java.sql.Connection as Db
            import java.sql.PreparedStatement
            import org.springframework.web.bind.annotation.GetMapping
            import org.springframework.web.bind.annotation.RequestParam
            import org.springframework.web.bind.annotation.RestController

            @RestController
            class Catalog(private val db: Db, private val foreign: Foreign) {
                @GetMapping("/catalog")
                fun search(@RequestParam term: String, unrelated: String, prepared: PreparedStatement) {
                    val stmt = this.db.createStatement()
                    val alias = "${term} example"
                    stmt.executeQuery(alias)
                    stmt.executeQuery(unrelated)
                    stmt.executeQuery("SELECT name FROM catalog")
                    prepared.setString(1, term)
                    prepared.executeQuery()
                    foreign.executeQuery(term)
                    if (false) { stmt.executeQuery(term) }
                }
            }
            """);
        var scan = source.Evidence();
        Assert.Single(scan.Coverage, f => f.Status == "scanned");
        var sql = scan.Evidence.OfType<KotlinEvidence>().Where(e => e.RuleId == "kotlin-jdbc-statement-query").ToArray();
        Assert.Equal(4, sql.Length);
        Assert.Single(sql, row => row.Context.Reachability.State == "unreachable");
        var path = Assert.Single(scan.SecurityPaths!);
        var sink = Assert.Single(sql, row => row.Id == path.SinkEvidenceId);
        Assert.Equal("alias", sink.Captures["query"].Text);
        Assert.Contains(sql, row => row.Context.OperandFacts?.Any(fact => fact.RemainingChecks.Contains(KotlinDocument.FixedSqlProof)) == true);

        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        Assert.Equal(1, Count("value"));
        Assert.Equal(2, Count("comprehensive"));

        int? Count(string selection) =>
            (int?)ReviewBundles.InventoryList(inventory, new(Selection: selection, Capability: "database_query"))["matching_count"];
    }

    [Fact]
    public void ImportedApiIdentityRejectsProjectTypeAndLocalShadowAtTheActualUse()
    {
        using var source = new TestRepository();
        source.Write("Other.kt", """
            package local
            class Runtime
            """);
        source.Write("App.kt", """
            package local
            import java.lang.Runtime as Jvm
            fun scan(command: String, Jvm: Fake) {
                Jvm.getRuntime().exec(command)
                Runtime.getRuntime().exec(command)
                java.lang.Runtime.getRuntime().exec(command)
            }
            fun admitted(command: String) {
                Jvm.getRuntime().exec(command)
            }
            """);
        source.Write("build.kts", """
            java.lang.Runtime.getRuntime().exec("build tool")
            """);
        var evidence = source.Evidence().Evidence.OfType<KotlinEvidence>().Where(e => e.RuleId == "kotlin-runtime-exec").ToArray();
        Assert.Equal(3, evidence.Length);
        Assert.Single(evidence, item => item.Location.Path == "build.kts");
        Assert.Single(evidence, item => item.EnclosingSymbol == "scan");
        Assert.Single(evidence, item => item.EnclosingSymbol == "admitted");
    }

    [Fact]
    public void PathsPreserveParentOperandAndDiscardUnselectedSitesInImpactScans()
    {
        using var source = new TestRepository();
        source.Write("Routes.kt", """
            import java.nio.file.Files
            import java.nio.file.Path
            import org.springframework.web.bind.annotation.GetMapping
            import org.springframework.web.bind.annotation.RequestParam
            import org.springframework.web.bind.annotation.RestController
            @RestController
            class Routes {
                @GetMapping("/route")
                fun handle(@RequestParam key: String) {
                    Files.readString(Path.of("root").resolve(key).normalize())
                    Files.writeString(Path.of("fixed"), key)
                    val replacement = unknown(key)
                    Files.readString(Path.of(replacement))
                }
            }
            """);
        source.Write("Other.kt", "fun unrelated() = java.lang.Runtime.getRuntime().exec(\"tool\")");
        var scope = ChangeRequest.Read(source.Repository, null, source.Write("selected.txt", "Routes.kt\n"), null, false, "files", "full");
        var scan = source.Evidence(scope);
        Assert.Equal("Routes.kt", Assert.Single(scan.Coverage).Path);
        var path = Assert.Single(scan.SecurityPaths!);
        Assert.Equal("filesystem_read", path.Capability);
        Assert.Equal(10, path.Steps[^1].Location.Start.Line);
    }
    [Fact]
    public void KtorRouteAliasesKeepOnlySourceBoundResponses()
    {
        using var source = new TestRepository();
        source.Write("Routes.kt", """
            import io.ktor.server.application.Application
            import io.ktor.server.response.respondText
            import io.ktor.server.routing.routing
            import io.ktor.server.routing.get as routeGet
            import io.ktor.http.ContentType

            fun Application.routes() {
                routing {
                    routeGet("/profile") {
                        val label = call.request.queryParameters["label"] ?: "default"
                        call.respondText(text = "Hello $label", contentType = ContentType.Text.Html)
                        call.respondText(text = label, contentType = ContentType.Text.Plain)
                    }
                }
            }
            """);
        var scan = source.Evidence();
        var output = Assert.Single(scan.Evidence.OfType<KotlinEvidence>(), e => e.RuleId == "kotlin-ktor-html-output");
        Assert.Equal("html_output", output.Capability);
        var path = Assert.Single(scan.SecurityPaths!);
        Assert.Equal(output.Id, path.SinkEvidenceId);
    }

    [Fact]
    public void PreparedStatementContextUsesOnlyTheExactImmutableReceiver()
    {
        using var source = new TestRepository();
        source.Write("Queries.kt", """
            import java.sql.Connection
            fun query(db: Connection, text: String, label: String) {
                val first = db.prepareStatement(text)
                val alias = first
                val second = db.prepareStatement("SELECT label FROM catalog")
                alias.setString(1, label)
                second.setInt(1, 10)
                first.executeQuery()
            }
            """);
        var scan = source.Evidence();
        var prepared = scan.Evidence.OfType<KotlinEvidence>().Where(e => e.RuleId == "kotlin-jdbc-prepare-query").ToArray();
        Assert.Equal(2, prepared.Length);
        var uses = prepared[0].Context.OperandFacts!.Where(f => f.Role == "kotlin_prepared_use").ToArray();
        Assert.Equal([6, 8], uses.Select(f => f.Location.Start.Line));
        Assert.Equal(7, Assert.Single(prepared[1].Context.OperandFacts!, f => f.Role == "kotlin_prepared_use").Location.Start.Line);
    }

    [Fact]
    public void SpringMutationMarkerRequiresTheOwnedRouteAndAnActualWriteCall()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Controller.kt", """
            import org.springframework.stereotype.Controller
            import org.springframework.web.bind.annotation.PostMapping as OnPost

            @Controller
            class Profiles(private val store: ProfilesStore) {
                @OnPost("/profile")
                fun updateProfile(profile: Profile) {
                    store.save(profile)
                }

                @OnPost("/preview")
                fun preview() {
                    val note = "store.save(profile)"
                }
            }
            """);
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var rows = ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "authorization"))["entries"]!.AsArray();
        var entry = Assert.Single(rows)!;
        Assert.Equal("framework-authorization-review-marker", (string?)entry["rule_id"]);
        Assert.Equal("updateProfile", (string?)entry["symbol"]);
    }

}
