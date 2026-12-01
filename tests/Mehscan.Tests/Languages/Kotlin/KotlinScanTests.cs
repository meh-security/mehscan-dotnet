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
        Assert.Equal("term", sink.Captures["dynamic_operands"].Text);
        Assert.Equal(sink.Captures["query"].Location, sink.Captures["query_composition"].Location);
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

                @OnPost("/new")
                fun newProfile(profile: Profile) = store.addProfile(profile)

                @OnPost("/remove")
                fun discardProfile(profile: Profile?) {
                    profile?.let { store.removeProfile(it) }
                }

                @OnPost("/preview")
                fun preview() {
                    val note = "store.save(profile)"
                    val later = { store.deleteProfile(profile) }
                }
            }
            """);
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var rows = ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "authorization"))["entries"]!.AsArray();
        Assert.All(rows, entry => Assert.Equal("framework-authorization-review-marker", (string?)entry!["rule_id"]));
        Assert.Equal(["discardProfile", "newProfile", "updateProfile"], rows.Select(e => (string?)e!["symbol"]).Order());
    }

    [Fact]
    public void KotlinMutationReviewsRecognizeKtorRoutingAndTypedResources()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Server.kt", """
            import io.ktor.server.application.*
            import io.ktor.server.resources.post as resourcePost
            import io.ktor.server.routing.*

            fun Application.module(store: Store) {
                routing { post("/items") { store.addItem(item) } }
            }

            fun Route.catalog(store: Store) {
                resourcePost<DeleteItem> { store.deleteItem(it.id) }
                post("/preview") { val sample = "store.deleteItem(it.id)" }
            }

            fun similar(store: Store) {
                post("/fake") { store.deleteItem(item) }
            }

            fun Route.shadowed(store: Store, post: (String, () -> Unit) -> Unit) {
                post("/shadowed") { store.deleteItem(item) }
            }
            """);
        source.Write("build.gradle.kts", """
            import io.ktor.server.routing.*
            fun Route.anExample(store: Store) {
                post("/build") { store.deleteItem(item) }
            }
            """);
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        foreach (string selection in new[] { "value", "comprehensive" })
        {
            var rows = ReviewBundles.InventoryList(inventory, new(Selection: selection, Capability: "authorization"))["entries"]!.AsArray();
            Assert.All(rows, entry => Assert.Equal("Server.kt", (string?)entry!["path"]));
            Assert.Equal(["post", "post<DeleteItem>"], rows.Select(e => (string?)e!["symbol"]).Order());
        }
    }

    [Fact]
    public void JavaIoOpensKeepTheExactPathAndAccessMode()
    {
        using var repo = new TestRepository();
        repo.Write("Opens.kt", """
            import java.io.File
            import java.io.FileDescriptor
            import java.io.FileInputStream as Input
            import java.io.FileReader
            import java.io.FileWriter
            import java.io.RandomAccessFile
            import org.springframework.web.bind.annotation.GetMapping
            import org.springframework.web.bind.annotation.RequestParam
            import org.springframework.web.bind.annotation.RestController

            @RestController
            class Catalog {
                @GetMapping("/resource")
                fun resource(@RequestParam name: String, fd: FileDescriptor, mode: String) {
                    Input(File(name)).use { stream -> println(stream) }
                    java.io.FileOutputStream(name, true)
                    FileReader("catalog.txt")
                    FileWriter("catalog.txt")
                    RandomAccessFile(File(name), "r")
                    RandomAccessFile(File(name), "rwd")
                    RandomAccessFile(File(name), mode)
                    Input(fd)
                    Input(FileDescriptor.`in`)
                    fun shadow(Input: (String) -> Int) { Input(name) }
                }
            }
            """);
        var scan = repo.Evidence();
        var rows = scan.Evidence.OfType<KotlinEvidence>().Where(e => e.RuleId.StartsWith("kotlin-filesystem-", StringComparison.Ordinal)).ToArray();
        Assert.Equal(7, rows.Length);
        Assert.Equal(["File(name)", "name", "\"catalog.txt\"", "\"catalog.txt\"", "File(name)", "File(name)", "File(name)"],
            rows.Select(e => e.Captures["path"].Text));
        Assert.Equal(["default:read", "default:write", "default:read", "default:write", "read:\"r\"", "write:\"rwd\"", "unresolved:mode"],
            rows.Select(e => Assert.Single(e.Context.OperandFacts!, fact => fact.Role == "filesystem_mode").Value));
        Assert.Equal(["filesystem_read", "filesystem_write", "filesystem_read", "filesystem_write", "filesystem_read",
            "filesystem_write", "filesystem_read"], rows.Select(e => e.Capability));
        Assert.Contains("effective_mode_and_successful_open", rows[^1].Context.OperandFacts!.Single().RemainingChecks);
        Assert.Equal(new[] { rows[0].Id, rows[1].Id, rows[4].Id, rows[5].Id }.Order(),
            scan.SecurityPaths!.Select(p => p.SinkEvidenceId).Order());
    }

    [Fact]
    public void ImportedHelperReturnsOnlyItsExactBoundParametersAndRespectsShadowing()
    {
        using var source = new TestRepository();
        source.Write("Helpers.kt", """
            package helpers
            import java.sql.Connection
            import java.sql.Statement
            fun compose(prefix: String, selected: String): String {
                val result = "SELECT " + selected
                return result
            }
            fun statement(connection: Connection): Statement = connection.createStatement()
            fun uncertain(input: String): String = delegated(input)
            private fun hidden(input: String): String = input
            """);
        source.Write("Routes.kt", """
            package routes
            import helpers.compose as query
            import helpers.hidden
            import helpers.statement
            import helpers.uncertain
            import java.sql.Connection
            import java.sql.Statement
            import org.springframework.web.bind.annotation.GetMapping
            import org.springframework.web.bind.annotation.RequestParam
            import org.springframework.web.bind.annotation.RestController

            @RestController
            class Routes {
                @GetMapping("/")
                fun read(@RequestParam selected: String, @RequestParam ignored: String, db: Connection, typed: Statement) {
                    statement(db).executeQuery(query(ignored, selected))
                    typed.executeQuery(uncertain(ignored))
                    typed.executeQuery(hidden(ignored))
                }
                @GetMapping("/shadow")
                fun shadow(@RequestParam input: String, typed: Statement) {
                    val query = { a: String, b: String -> "fixed" }
                    typed.executeQuery(query(input, input))
                }
            }
            """);
        var scope = ChangeRequest.Read(source.Repository, null, source.Write("selected.txt", "Routes.kt\n"), null, false, "files", "full");
        var scan = source.Evidence(scope);
        Assert.Equal("Routes.kt", Assert.Single(scan.Coverage).Path);
        var path = Assert.Single(scan.SecurityPaths!);
        var parameter = Assert.Single(scan.Evidence.OfType<KotlinEvidence>(), e => e.Id == path.SourceEvidenceId);
        Assert.Equal("selected", parameter.Captures["parameter"].Text);
        Assert.Contains(path.Steps, step => step.Location.Path == "Helpers.kt");
        Assert.Contains(path.Steps, step => step.Kind == "assignment" && step.Location.Path == "Routes.kt");
        Assert.Single(source.Scan()["security_paths"]!.AsArray());
    }

    [Fact]
    public void NumericQueryFactsRequireEveryInterpolatedValueToBeAnOwnedInteger()
    {
        using var source = new TestRepository();
        source.Write("Query.kt", """
            import java.sql.Statement
            fun query(db: Statement, count: Int, amount: Long, label: String) {
                val integerQuery = "SELECT value FROM listing WHERE id = $count LIMIT ${amount}"
                db.executeQuery(integerQuery)
                db.executeQuery("SELECT value FROM listing WHERE id = $count AND label = '$label'")
            }
            """);
        var sql = source.Evidence().Evidence.OfType<KotlinEvidence>().Where(e => e.RuleId == "kotlin-jdbc-statement-query").ToArray();
        Assert.Equal(2, sql.Length);
        var fact = Assert.Single(sql[0].Context.OperandFacts!, f => f.Role == "kotlin_numeric_query_operand");
        Assert.Equal("count: kotlin.Int, amount: kotlin.Long", fact.Value);
        Assert.Equal("count, label", sql[1].Captures["dynamic_operands"].Text);
        Assert.DoesNotContain(sql[1].Context.OperandFacts!, f => f.Role == "kotlin_numeric_query_operand");
    }

    [Fact]
    public void WebClientReviewCitesOnlyTheRequestForwardedByTheFilter()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("Client.kt", """
            import java.net.URI
            import org.springframework.web.reactive.function.client.ClientRequest
            import org.springframework.web.reactive.function.client.WebClient

            fun unused(client: WebClient, destination: String): String {
                val unusedResponse = client.get().uri(destination).retrieve().bodyToMono(String::class.java)
                return "done"
            }
            fun returned(client: WebClient, destination: String) =
                client.get().uri(destination).retrieve().bodyToMono(String::class.java)
            fun filtered(destination: String, other: String): String? {
                val client = WebClient.builder().filter { request, next ->
                    val unused = ClientRequest.from(request).url(URI.create(other)).build()
                    next.exchange(request)
                }.filter { request, next ->
                    next.exchange(ClientRequest.from(request).url(URI.create(other)).build())
                }.build()
                return client.get().uri(URI.create(destination)).retrieve().bodyToMono(String::class.java).block()
            }
            """);
        var uri = source.Evidence().Evidence.OfType<KotlinEvidence>().Where(e => e.RuleId == "kotlin-webclient-uri").ToArray();
        Assert.Equal(3, uri.Length);
        Assert.Equal("resource", uri[0].Kind);
        Assert.Equal("sink", uri[1].Kind);
        Assert.False(uri[1].Captures.ContainsKey("consumer"));
        Assert.Contains(".block()", uri[2].Captures["consumer"].Text);
        var facts = uri[2].Context.OperandFacts!;
        Assert.Contains(facts, f => f.Value == "uri_value");
        Assert.Single(facts, f => f.Value == "filter_forwards_original");
        Assert.Single(facts, f => f.Value == "filter_forwards_replacement");
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var entries = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive", Capability: "outbound_network_request"))["entries"]!.AsArray();
        Assert.Equal(2, entries.Count);
        Assert.DoesNotContain(entries, entry => (string?)entry?["symbol"] == "unused");
    }

    [Fact]
    public void TlsDefaultsRespectConnectionCreationOrderAndJwtFactsKeepTokenIdentity()
    {
        using var source = new TestRepository();
        source.Write("Policy.kt", """
            import com.auth0.jwt.JWT
            import com.auth0.jwt.algorithms.Algorithm
            import com.auth0.jwt.interfaces.JWTVerifier
            import java.net.URL
            import javax.net.ssl.HttpsURLConnection
            import javax.net.ssl.SSLSocketFactory

            fun tls(factory: SSLSocketFactory, endpoint: String) {
                val prior = URL(endpoint).openConnection() as HttpsURLConnection
                HttpsURLConnection.setDefaultSSLSocketFactory(factory)
                val subsequent = URL(endpoint).openConnection() as HttpsURLConnection
                prior.connect()
                subsequent.connect()
            }
            fun decode(verifier: JWTVerifier, first: String, second: String) {
                verifier.verify(second)
                try { verifier.verify(first) } catch (_: IllegalArgumentException) {}
                JWT.decode(first)
                JWT.require(Algorithm.none()).build().verify(second)
            }
            """);
        var evidence = source.Evidence().Evidence.OfType<KotlinEvidence>().ToArray();
        var defaultPolicy = Assert.Single(evidence, e => e.RuleId == "kotlin-tls-default-policy");
        Assert.Contains(defaultPolicy.Context.OperandFacts!, f => f.Value == "Connection created before this setter");
        Assert.Contains(defaultPolicy.Context.OperandFacts!, f => f.Value == "Connection created after this setter in the same block");
        var decode = Assert.Single(evidence, e => e.RuleId == "kotlin-auth0-jwt-decode");
        var matched = Assert.Single(decode.Context.OperandFacts!, f => f.Role == "kotlin_jwt_same_token");
        Assert.Contains("catch", Assert.Single(matched.RemainingChecks));
        Assert.Contains(evidence, e => e.Context.OperandFacts?.Any(f => f.Value == "Algorithm.none on the bound verifier") == true);
    }

    [Fact]
    public void WebClientProviderContextRequiresAUniqueExplicitQualifier()
    {
        using var source = new TestRepository();
        source.Write("ClientConfig.kt", """
            import org.springframework.context.annotation.Bean
            import org.springframework.context.annotation.Configuration
            import org.springframework.web.reactive.function.client.WebClient
            @Configuration
            class ClientConfig {
                @Bean
                fun qualifiedClient(): WebClient = WebClient.builder().baseUrl("https://example.com").build()
            }
            """);
        source.Write("Routes.kt", """
            import org.springframework.beans.factory.annotation.Qualifier
            import org.springframework.web.reactive.function.client.WebClient
            class Routes(@Qualifier("qualifiedClient") private val client: WebClient, private val other: WebClient) {
                fun qualified(url: String) = client.get().uri(url).retrieve().bodyToMono(String::class.java)
                fun opaque(url: String) = other.get().uri(url).retrieve().bodyToMono(String::class.java)
            }
            """);
        var uri = source.Evidence().Evidence.OfType<KotlinEvidence>().Where(e => e.RuleId == "kotlin-webclient-uri").ToArray();
        Assert.Equal(2, uri.Length);
        Assert.Contains(uri[0].Context.OperandFacts!, f => f.Location.Path == "ClientConfig.kt" && f.Value == "baseUrl");
        Assert.DoesNotContain(uri[1].Context.OperandFacts!, f => f.Location.Path == "ClientConfig.kt");
    }

}
