using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Kotlin.Tests;

public sealed class KotlinRuntimeAndDispatchTests
{
    [Fact]
    public void ConstructedReceiverChoicesRequireEveryBranchToKeepTheSameSdkMethod()
    {
        using var repo = new TestRepository();
        repo.Write("Bridge.java", """
            package sample;
            import org.springframework.jdbc.core.JdbcTemplate;
            public class Bridge extends JdbcTemplate {}
            """);
        repo.Write("Changed.java", """
            package sample;
            public class Changed extends Bridge {
                public void execute(String text) { System.out.println(text); }
            }
            """);
        repo.Write("Caller.kt", """
            package sample
            open class Intermediate : Bridge(), java.io.Serializable
            fun query(flag: Boolean, input: Bridge, text: String) {
                val bound: Bridge = Bridge()
                val safe: Bridge = if (flag) Intermediate() else Bridge()
                val different: Bridge = if (flag) Changed() else Bridge()
                bound.execute(text)
                safe.execute(text)
                different.execute(text)
                input.execute(text)
                val selected: Bridge = when {
                    flag -> Intermediate()
                    else -> Bridge()
                }
                selected.execute(text)
            }
            """);
        var calls = repo.Evidence().Evidence.OfType<KotlinEvidence>().Where(e => e.RuleId == "kotlin-jdbc-template-query").ToArray();
        Assert.Equal([7, 8, 15], calls.Select(call => call.Location.Start.Line));
        Assert.Contains(calls[1].Context.OperandFacts!, f => f.Location.Path == "Bridge.java" && f.Role == "kotlin_jvm_inherited_boundary");
    }

    [Fact]
    public void PersistenceAndSpringTypedCallsKeepTheirReceiverAndQueryBoundaries()
    {
        using var repo = new TestRepository();
        repo.Write("Queries.kt", """
            import javax.persistence.EntityManager as LegacyManager
            import jakarta.persistence.EntityManager
            import jakarta.persistence.criteria.CriteriaQuery
            import org.springframework.jdbc.core.JdbcTemplate
            import org.springframework.jdbc.core.PreparedStatementCallback
            import org.springframework.jdbc.core.namedparam.NamedParameterJdbcOperations

            class Lookalike {
                fun createQuery(text: String) = text
                fun execute(text: String, action: () -> Int) = action()
            }
            fun persistence(legacy: LegacyManager, manager: EntityManager, criteria: CriteriaQuery<String>, fake: Lookalike) {
                legacy.createQuery("SELECT p FROM Person p")
                manager.createNativeQuery("SELECT 2", Int::class.java)
                manager.createQuery(criteria)
                fake.createQuery("SELECT 3")
            }
            fun jdbc(jdbc: JdbcTemplate, named: NamedParameterJdbcOperations, parameters: Map<String, Any>,
                     callback: PreparedStatementCallback<Int>, fake: Lookalike) {
                jdbc.execute("SELECT 4") { 4 }
                named.execute("SELECT 5", parameters) { 5 }
                jdbc.execute(callback)
                fake.execute("SELECT 6") { 6 }
            }
            """);
        var evidence = repo.Evidence().Evidence.OfType<KotlinEvidence>().ToLookup(e => e.RuleId);
        Assert.Equal(["\"SELECT p FROM Person p\"", "\"SELECT 2\""],
            evidence["kotlin-persistence-query"].Select(e => e.Captures["query"].Text));
        Assert.Equal(["\"SELECT 4\"", "\"SELECT 5\""],
            evidence["kotlin-jdbc-template-query"].Select(e => e.Captures["query"].Text));
    }

    [Fact]
    public void CustomAdaptersPreserveTheStorageSlotAndRejectDifferentNumericKeys()
    {
        using var repo = new TestRepository();
        repo.Write("Store.kt", """
            package catalog
            import jakarta.persistence.Entity
            import jakarta.persistence.Id
            import org.springframework.data.jpa.repository.JpaRepository
            @Entity
            class Entry(@Id val id: Long, var label: String)
            interface Entries : JpaRepository<Entry, Long>
            class Store(private val items: Entries) {
                fun put(entry: Entry) = items.save(entry)
                fun load(id: Long): Entry = items.findById(id).orElseThrow()
                fun unknown(id: Long): Entry = items.findById(change(id)).orElseThrow()
            }
            """);
        repo.Write("Writer.kt", """
            package catalog
            import org.springframework.web.bind.annotation.PostMapping
            import org.springframework.web.bind.annotation.RequestParam
            import org.springframework.web.bind.annotation.RestController
            @RestController
            class Writer(private val store: Store) {
                @PostMapping("/entries")
                fun create(@RequestParam label: String) {
                    val entry = Entry(7L, label)
                    store.put(entry)
                }
            }
            """);
        repo.Write("Reader.kt", """
            package catalog
            import io.ktor.http.ContentType
            import io.ktor.server.application.ApplicationCall
            import io.ktor.server.response.respondText
            suspend fun view(call: ApplicationCall, store: Store, selector: Long) {
                call.respondText(store.load(7L).label, ContentType.Text.Html)
                call.respondText(store.load(8L).label, ContentType.Text.Html)
                call.respondText(store.load(selector).label, ContentType.Text.Html)
                call.respondText(store.unknown(7L).label, ContentType.Text.Html)
            }
            """);
        var paths = repo.Evidence().SecurityPaths!;
        Assert.Equal(2, paths.Length);
        var exact = Assert.Single(paths, path => path.Steps[^1].Location.Start.Line == 6);
        Assert.Contains("declared primary key matches", Assert.Single(exact.UncertaintyReasons!));
        Assert.Equal(2, exact.Steps.Count(s => s.Location.Path == "Store.kt" && s.Symbol!.Contains("adapter", StringComparison.Ordinal)));
        var unresolved = Assert.Single(paths, path => path.Steps[^1].Location.Start.Line == 8);
        Assert.Contains("Row identity", Assert.Single(unresolved.UncertaintyReasons!));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void HoconIncludesAndSubstitutionsResolveWithCitationsAndRejectCycles(bool cycle)
    {
        using var repo = new TestRepository();
        KtorSource(repo);
        repo.Write("server/src/main/resources/application.conf", """
            include required(file("routes.conf"))
            ktor.application.modules = ${settings.modules}
            """);
        repo.Write("server/src/main/resources/routes.conf", cycle ? """
            include "application.conf"
            settings.modules = [ catalog.ServerKt.module ]
            """ : "settings.modules = [ catalog.ServerKt.module ]");
        var sink = Assert.Single(repo.Evidence().Evidence.OfType<KotlinEvidence>(), e => e.RuleId == "kotlin-ktor-redirect");
        var facts = sink.Context.OperandFacts ?? [];
        if (cycle)
        {
            Assert.DoesNotContain(facts, fact => fact.Role.StartsWith("kotlin_ktor_", StringComparison.Ordinal));
            return;
        }
        var module = Assert.Single(facts, fact => fact.Role == "kotlin_ktor_module_configuration");
        Assert.EndsWith("/routes.conf", module.Location.Path, StringComparison.Ordinal);
        Assert.Equal("catalog.ServerKt.module", module.Value);
        Assert.Equal(2, facts.Count(f => f.Role == "kotlin_ktor_configuration_dependency"));
    }

    [Fact]
    public void RuntimeModuleObservationBindsExactReviewAndSourceHashes()
    {
        using var repo = new TestRepository();
        using var artifacts = new TestRepository();
        string source = KtorSource(repo);
        string config = "server/src/main/resources/application.conf";
        repo.Write(config, "ktor.application.modules = [ catalog.ServerKt.module ]");
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(repo.Root, inventory, false, null, null, null, out _);
        var summary = JsonNode.Parse(File.ReadAllText(Path.Combine(inventory, "inventory.json")))!;
        string reviewId = (string)Assert.Single(summary["entries"]!.AsArray())!["review_id"]!;
        var row = new JsonObject
        {
            ["review_id"] = reviewId, ["kind"] = "ktor_module_loaded", ["source_sha256"] = Hash(source),
            ["declaration_path"] = config, ["declaration_line"] = 1, ["declaration_sha256"] = Hash(config),
            ["module"] = "catalog.ServerKt.module"
        };
        var wire = new JsonObject
        {
            ["schema_version"] = "1", ["source_fingerprint"] = summary["source_fingerprint"]!.DeepClone(),
            ["deployment"] = "test-service", ["build"] = "build-7", ["observed_at"] = "2026-12-01T12:00:00Z",
            ["observations"] = new JsonArray(row)
        };
        string runtime = artifacts.Write("runtime.json", wire.ToJsonString());
        string output = Path.Combine(artifacts.Root, "facts.json");
        var recorded = ReviewBundles.ReviewFacts(inventory, repo.Root, null, null, output, null, runtime);
        Assert.Equal("supplied_kotlin_runtime_observation", (string?)recorded["origin"]);
        Assert.Contains("reported loading Ktor module catalog.ServerKt.module", (string?)recorded["facts"]![0]!["statement"]);
        Assert.Equal(recorded.ToJsonString(), ReviewBundles.ReviewFacts(inventory, repo.Root, null, output, null, null).ToJsonString());

        row["module"] = "catalog.ServerKt.unrelated";
        File.WriteAllText(runtime, wire.ToJsonString());
        Assert.Throws<InvalidDataException>(() => ReviewBundles.ReviewFacts(inventory, repo.Root, null, null, output, null, runtime));
        row["module"] = "catalog.ServerKt.module";
        row["source_sha256"] = new string('0', 64);
        File.WriteAllText(runtime, wire.ToJsonString());
        Assert.Throws<InvalidDataException>(() => ReviewBundles.ReviewFacts(inventory, repo.Root, null, null, output, null, runtime));

        string Hash(string relative) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(Path.Combine(repo.Root, relative))));
    }

    [Fact]
    public void RuntimeSecurityOptionCanRecordADifferentObservedValueForTheSameGuard()
    {
        using var repo = new TestRepository();
        using var artifacts = new TestRepository();
        const string configuration = "SecurityConfig.kt";
        const string controller = "Commands.kt";
        string declaration = repo.Write(configuration, """
            import org.springframework.context.annotation.Configuration
            import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity
            @Configuration
            @EnableMethodSecurity(securedEnabled = true)
            class MethodSecurity
            """);
        string source = repo.Write(controller, """
            import org.springframework.security.access.annotation.Secured
            import org.springframework.web.bind.annotation.PostMapping
            import org.springframework.web.bind.annotation.RestController
            @RestController
            class Commands(private val items: Items) {
                @Secured("ROLE_ADMIN")
                @PostMapping("/items")
                fun add() { items.save("sample") }
            }
            """);
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(repo.Root, inventory, false, null, null, null, out _);
        var summary = JsonNode.Parse(File.ReadAllText(Path.Combine(inventory, "inventory.json")))!;
        var review = Assert.Single(summary["entries"]!.AsArray())!;
        var wire = new JsonObject
        {
            ["schema_version"] = "1", ["source_fingerprint"] = summary["source_fingerprint"]!.DeepClone(),
            ["deployment"] = "test-service", ["build"] = "build-7", ["observed_at"] = "2026-12-01T15:00:00+01:00",
            ["observations"] = new JsonArray(new JsonObject
            {
                ["review_id"] = review["review_id"]!.DeepClone(), ["kind"] = "spring_method_security", ["source_sha256"] = Hash(source),
                ["declaration_path"] = configuration, ["declaration_line"] = 4, ["declaration_sha256"] = Hash(declaration),
                ["option"] = "securedEnabled", ["enabled"] = false
            })
        };
        string runtime = artifacts.Write("runtime.json", wire.ToJsonString());
        string output = Path.Combine(artifacts.Root, "facts.json");
        var recorded = ReviewBundles.ReviewFacts(inventory, repo.Root, null, null, output, null, runtime);
        Assert.Contains("reported securedEnabled=false", (string?)recorded["facts"]![0]!["statement"]);
        Assert.Equal(2, recorded["facts"]![0]!["citations"]!.AsArray().Count);

        static string Hash(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));
    }

    private static string KtorSource(TestRepository repo)
    {
        const string file = "server/src/main/kotlin/Server.kt";
        repo.Write(file, """
            package catalog
            import io.ktor.server.application.Application
            import io.ktor.server.response.respondRedirect
            import io.ktor.server.routing.get
            import io.ktor.server.routing.routing
            fun Application.module() {
                routing { get("/go") { call.respondRedirect(call.request.queryParameters["next"]!!) } }
            }
            """);
        return file;
    }
}
