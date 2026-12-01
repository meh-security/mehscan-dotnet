using Mehscan.Testing;

namespace Mehscan.Kotlin.Tests;

public sealed class KotlinProjectTests
{
    [Fact]
    public void FinalJavaAndKotlinReceiverTypesKeepInheritedSdkIdentityUntilAnOverride()
    {
        using var repo = new TestRepository();
        repo.Write("Bridge.java", """
            package project;
            import org.springframework.jdbc.core.JdbcTemplate;
            public class Bridge extends JdbcTemplate {}
            """);
        repo.Write("Closed.java", """
            package project;
            public final class Closed extends Bridge {}
            """);
        repo.Write("Changed.java", """
            package project;
            public final class Changed extends Bridge {
                public void execute(String text) { System.out.println(text); }
            }
            """);
        repo.Write("Caller.kt", """
            package project
            import project.Closed as Sql
            class Local : Bridge()
            class Replaced : Bridge() { override fun execute(text: String) { println(text) } }
            fun check(sql: Sql, local: Local, changed: Changed, replaced: Replaced, base: Bridge, text: String) {
                sql.execute(text)
                local.execute(text)
                changed.execute(text)
                replaced.execute(text)
                base.execute(text)
            }
            """);
        var scope = Selected(repo, "Caller.kt");
        var scan = repo.Evidence(scope);
        Assert.Equal("Caller.kt", Assert.Single(scan.Coverage).Path);
        var queries = scan.Evidence.OfType<KotlinEvidence>().Where(e => e.RuleId == "kotlin-jdbc-template-query").ToArray();
        Assert.Equal(2, queries.Length);
        Assert.Equal(["Closed.java", "Bridge.java"], HopPaths(queries[0]));
        Assert.Equal(["Caller.kt", "Bridge.java"], HopPaths(queries[1]));
        Assert.Equal(queries.Select(e => e.Id),
            repo.Evidence().Evidence.OfType<KotlinEvidence>().Where(e => e.RuleId == "kotlin-jdbc-template-query").Select(e => e.Id));

        static string[] HopPaths(KotlinEvidence e) => e.Context.OperandFacts!.Where(f => f.Role == "kotlin_jvm_inherited_boundary")
            .Select(f => f.Location.Path).ToArray();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void StoredStringPathUsesTheSameRepositoryAndPropertyAcrossRequests(bool constructorAndKotlinLookup)
    {
        using var repo = new TestRepository();
        repo.Write("Entities.kt", """
            package catalog
            import jakarta.persistence.Entity
            import jakarta.persistence.Transient
            import org.springframework.data.jpa.repository.JpaRepository
            @Entity
            class Entry(var description: String, @Transient var preview: String)
            interface Entries : JpaRepository<Entry, Long>
            interface OtherEntries : JpaRepository<Entry, Long>
            """);
        string writer = """
            package catalog
            import org.springframework.web.bind.annotation.PostMapping
            import org.springframework.web.bind.annotation.RequestParam
            import org.springframework.web.bind.annotation.RestController
            @RestController
            class Writer(private val entries: Entries) {
                @PostMapping("/entries")
                fun save(@RequestParam label: String) {
                    val item = Entry("", "")
                    item.description = label
                    item.preview = label
                    entries.save(item)
                }
            }
            """;
        string reader = """
            package catalog
            import io.ktor.http.ContentType
            import io.ktor.server.application.ApplicationCall
            import io.ktor.server.response.respondText
            import org.springframework.data.repository.findByIdOrNull as find
            suspend fun view(call: ApplicationCall, entries: Entries, other: OtherEntries, id: Long) {
                val item = entries.findById(id).orElseThrow()
                call.respondText(item.description, ContentType.Text.Html)
                call.respondText(other.findById(id).get().description, ContentType.Text.Html)
                call.respondText(entries.findById(id).get().preview, ContentType.Text.Html)
                val fixed = entries.findById(id).get()
                fixed.description = "fixed"
                call.respondText(fixed.description, ContentType.Text.Html)
            }
            """;
        if (constructorAndKotlinLookup)
        {
            writer = writer.Replace("Entry(\"\", \"\")\n        item.description = label", "Entry(preview = \"\", description = label)", StringComparison.Ordinal);
            reader = reader.Replace("entries.findById(id).orElseThrow()", "entries.find(id)!!", StringComparison.Ordinal);
        }
        repo.Write("Writer.kt", writer);
        repo.Write("Reader.kt", reader);
        var scan = repo.Evidence(Selected(repo, "Reader.kt"));
        Assert.Equal("Reader.kt", Assert.Single(scan.Coverage).Path);
        var path = Assert.Single(scan.SecurityPaths!);
        var evidence = Assert.Single(scan.Evidence.OfType<KotlinEvidence>(), e => e.RuleId == KotlinDocument.StoredSource);
        Assert.Equal(evidence.Id, path.SourceEvidenceId);
        Assert.Equal("item.description", evidence.Captures["property"].Text);
        Assert.Contains(path.Steps, step => step.Location.Path == "Writer.kt" && step.Kind == "assignment");
        Assert.Contains(path.Steps, step => step.Location.Path == "Entities.kt");
        Assert.Contains("Row identity", Assert.Single(path.UncertaintyReasons!));
        Assert.Single(repo.Scan()["security_paths"]!.AsArray());
    }

    [Theory]
    [InlineData("application.conf", """
        # Ktor deployment configuration π
        ktor {
          deployment { port = ${?PORT} }
          application {
            modules = [ "catalog.ServerKt.module" ]
          }
        }
        """)]
    [InlineData("application.yaml", """
        # Ktor deployment configuration π
        ktor:
          application:
            modules:
              - catalog.ServerKt.module
        """)]
    public void KtorModuleConfigurationFollowsAnExactRouteExtensionAcrossFiles(string file, string config)
    {
        using var repo = new TestRepository();
        string program = "server/src/main/kotlin/";
        repo.Write("server/src/main/resources/" + file, config);
        repo.Write("sibling/src/main/resources/application.conf", "ktor.application.modules = [ catalog.RoutesKt.orphan ]");
        repo.Write(program + "Server.kt", """
            package catalog
            import io.ktor.server.application.*
            import io.ktor.server.routing.*
            import routes.catalog as mount
            fun Application.module() {
                val prefix = "/catalog"
                routing { route(prefix) { register() } }
            }
            private fun Route.register() { mount() }
            """);
        repo.Write(program + "Unused.kt", """
            package catalog
            import io.ktor.server.routing.Route
            import routes.orphan
            private fun Route.register() { orphan() }
            """);
        repo.Write(program + "Routes.kt", """
            package routes
            import io.ktor.server.routing.Route
            import io.ktor.server.routing.get
            import io.ktor.server.response.respondRedirect
            fun Route.catalog() {
                get("/open") { call.respondRedirect(call.request.queryParameters["next"]!!) }
            }
            fun Route.orphan() {
                get("/orphan") { call.respondRedirect(call.request.queryParameters["next"]!!) }
            }
            """);
        var scan = repo.Evidence(Selected(repo, program + "Routes.kt"));
        var sinks = scan.Evidence.OfType<KotlinEvidence>().Where(e => e.RuleId == "kotlin-ktor-redirect").ToArray();
        Assert.Equal(2, sinks.Length);
        var facts = sinks[0].Context.OperandFacts!;
        var declaration = Assert.Single(facts, f => f.Role == "kotlin_ktor_module_configuration");
        Assert.EndsWith(file, declaration.Location.Path, StringComparison.Ordinal);
        var bytes = System.Text.Encoding.UTF8.GetBytes(config);
        Assert.Equal("catalog.ServerKt.module", System.Text.Encoding.UTF8
            .GetString(bytes.AsSpan(declaration.Location.Start.ByteOffset, declaration.Location.End.ByteOffset - declaration.Location.Start.ByteOffset)).Trim('"'));
        var mounts = facts.Where(f => f.Role == "kotlin_ktor_route_mount").ToArray();
        Assert.Equal(2, mounts.Length);
        Assert.All(mounts, f => Assert.Equal(program + "Server.kt", f.Location.Path));
        Assert.DoesNotContain(sinks[1].Context.OperandFacts ?? [], f => f.Role.StartsWith("kotlin_ktor_", StringComparison.Ordinal));
    }

    [Fact]
    public void SpringMethodSecurityOptionsAndProfileRemainSeparateSourceFacts()
    {
        using var repo = new TestRepository();
        repo.Write("Configuration.kt", """
            import org.springframework.context.annotation.Configuration
            import org.springframework.context.annotation.Profile
            import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity
            @Configuration
            @Profile("release")
            @EnableMethodSecurity(prePostEnabled = false, securedEnabled = true)
            class MethodSecurity
            """);
        repo.Write("Commands.kt", """
            import org.springframework.security.access.annotation.Secured
            import org.springframework.security.access.prepost.PreAuthorize
            class Commands {
                @PreAuthorize("hasRole('ADMIN')")
                fun one() {}
                @Secured("ROLE_ADMIN")
                fun two() {}
            }
            """);
        var observations = repo.Evidence().Evidence.OfType<KotlinEvidence>().Where(e => e.RuleId == "kotlin-method-authorization").ToArray();
        Assert.Equal(2, observations.Length);
        Assert.Contains(observations[0].Context.OperandFacts!, f => f.Value.StartsWith("prePostEnabled is disabled", StringComparison.Ordinal));
        Assert.Contains(observations[1].Context.OperandFacts!, f => f.Value.StartsWith("securedEnabled is enabled", StringComparison.Ordinal));
        Assert.All(observations, e => Assert.Contains(e.Context.OperandFacts!, f =>
            f.Role == "kotlin_spring_method_security_condition" && f.Location.Path == "Configuration.kt"));
    }

    private static ChangeRequest? Selected(TestRepository repo, string path) =>
        ChangeRequest.Read(repo.Repository, null, repo.Write("selected.txt", path + "\n"), null, false, "files", "full");
}
