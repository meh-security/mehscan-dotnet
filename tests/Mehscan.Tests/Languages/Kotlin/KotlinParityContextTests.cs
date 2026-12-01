using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Kotlin.Tests;

public sealed class KotlinParityContextTests
{
    [Fact]
    public void SavedKotlinBundlesCiteTheTypedCallerAndItsSpringBindingPolicy()
    {
        using var repo = new TestRepository();
        using var artifacts = new TestRepository();
        repo.Write("Reader.kt", """
            package catalog
            import java.io.File
            import java.io.FileInputStream

            interface CatalogReader {
                fun countBytes(limit: Int): Int
            }
            class ConfiguredReader(private val file: File) : CatalogReader {
                override fun countBytes(limit: Int): Int {
                    val file = "display label"
                    return FileInputStream(this.file).use { it.readNBytes(limit.coerceIn(0, 256)).size }
                }
            }
            """);
        repo.Write("Controller.kt", """
            package catalog
            import org.springframework.web.bind.WebDataBinder
            import org.springframework.web.bind.annotation.GetMapping
            import org.springframework.web.bind.annotation.InitBinder
            import org.springframework.web.bind.annotation.RestController

            open class Defaults(var limit: Int = 16)
            class Options : Defaults()

            @RestController
            class CatalogController(private val reader: CatalogReader) {
                @InitBinder
                fun allowed(binder: WebDataBinder) { binder.setAllowedFields("limit") }

                @GetMapping("/count")
                fun count(options: Options): Int = reader.countBytes(options.limit)
            }
            """);
        repo.Write("Unrelated.kt", """
            package catalog
            class Unrelated {
                fun countBytes(limit: Int) = limit
            }
            fun unrelated(reader: Unrelated) = reader.countBytes(2)
            """);

        JsonArray Facts() => Assert.Single(repo.Reviews()["observation_reviews"]!.AsArray())!["facts"]!.AsArray();
        var facts = Facts();
        var caller = Assert.Single(facts, f => (string?)f!["role"] == "exact_caller_context")!;
        Assert.Equal("count", (string?)caller["symbol"]);
        Assert.Equal("Controller.kt", (string?)caller["location"]!["path"]);
        var member = Assert.Single(facts, f => (string?)f!["role"] == "member_receiver_binding_context")!;
        Assert.Contains("private val file: File", (string)member["excerpt"]!);
        string[] policyRoles = ["caller_binding_policy_context", "request_model_type_context", "request_model_base_context",
            "spring_model_argument_binding_context", "exact_caller_context", "member_receiver_binding_context"];
        Assert.All(policyRoles, role => Assert.Contains(facts, f => (string?)f!["role"] == role));
        Assert.All(facts, f => Assert.NotEqual("Unrelated.kt", (string?)f!["location"]!["path"]));

        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(repo.Root, inventory, false, null, null, null, out _);
        foreach (string lane in new[] { "value", "comprehensive" })
        {
            var row = Assert.Single(ReviewBundles.InventoryList(inventory, new(Selection: lane, Capability: "filesystem_read"))["entries"]!.AsArray());
            string output = Path.Combine(artifacts.Root, lane);
            ReviewBundles.BuildRun(repo.Root, output, 6, false, 128_000, 5, null,
                new(Inventory: inventory, ReviewIds: [(string)row!["review_id"]!]), null);
            string request = File.ReadAllText(Assert.Single(Directory.GetFiles(Path.Combine(output, "requests"), "*.json")));
            Assert.All(policyRoles, role => Assert.Contains(role, request));
        }

        repo.Write("Alternative.kt", """
            package catalog
            class Alternative : CatalogReader {
                override fun countBytes(limit: Int) = limit
            }
            """);
        Assert.DoesNotContain(Facts(), f => (string?)f!["role"] == "exact_caller_context");
    }

    [Fact]
    public void SpringMutationFollowsUniqueMemberWritesAndInjectedAssignments()
    {
        using var repo = new TestRepository();
        using var artifacts = new TestRepository();
        repo.Write("Lifecycle.kt", """
            package catalog
            class Item(var priority: Int)
            class Settings(var priority: Int)
            class ItemLifecycle(private val repository: Store) {
                fun markProgress(item: Item) { repository.save(item) }
                fun preview(item: Item) = item.priority
                fun markAmbiguous(item: Item) { repository.save(item) }
                fun markAmbiguous(label: String) = label
            }
            """);
        repo.Write("Controller.kt", """
            package catalog
            import org.springframework.web.bind.annotation.PostMapping
            import org.springframework.web.bind.annotation.RestController

            @RestController
            class Catalog(private val settings: Settings, private val lifecycle: ItemLifecycle, private val store: Store) {
                @PostMapping("/priority")
                fun setPriority(item: Item?) {
                    item?.let { settings.priority = it.priority }
                }

                @PostMapping("/compat")
                fun compatibility(item: Item) { saveCatalog(item) }

                @PostMapping("/save")
                fun saveCatalog(item: Item) { store.save(item) }

                @PostMapping("/mark")
                fun progress(item: Item) { lifecycle.markProgress(item) }

                @PostMapping("/preview")
                fun preview(item: Item): Int {
                    item.priority = 1
                    return lifecycle.preview(item)
                }

                @PostMapping("/ambiguous")
                fun ambiguity(item: Item) { lifecycle.markAmbiguous(item) }
            }
            """);
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(repo.Root, inventory, false, null, null, null, out _);
        var rows = ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "authorization"))["entries"]!.AsArray();
        Assert.Equal(["compatibility", "progress", "saveCatalog", "setPriority"], rows.Select(e => (string?)e!["symbol"]).Order());
        var review = Assert.Single(repo.Reviews()["observation_reviews"]!.AsArray(),
            row => row!["facts"]!.AsArray().Any(f => (string?)f!["role"] == "kotlin_mutation_target" &&
                (string?)f["location"]!["path"] == "Lifecycle.kt"));
        Assert.Contains(review!["facts"]!.AsArray(), f => (string?)f!["role"] == "kotlin_mutation_operation" &&
            (string?)f["location"]!["path"] == "Lifecycle.kt");
    }

    [Fact]
    public void JavaNioChannelsCaptureKnownAndUnresolvedOpenModes()
    {
        using var repo = new TestRepository();
        repo.Write("Channels.kt", """
            import java.nio.channels.FileChannel as Channel
            import java.nio.file.Files
            import java.nio.file.Path
            import java.nio.file.StandardOpenOption.READ
            import java.nio.file.StandardOpenOption.WRITE as WriteMode
            import java.nio.file.StandardOpenOption.CREATE
            import java.nio.file.OpenOption

            fun inspect(path: Path, options: Set<OpenOption>, local: FakeFiles) {
                Channel.open(path)
                Channel.open(path, READ)
                Files.newByteChannel(path, WriteMode, CREATE)
                Files.newByteChannel(path, options)
                local.newByteChannel(path, WriteMode)
            }
            """);
        var rows = repo.Evidence().Evidence.OfType<KotlinEvidence>().ToArray();
        Assert.Equal(["filesystem_read", "filesystem_read", "filesystem_write", "filesystem_read"], rows.Select(e => e.Capability));
        Assert.All(rows, e => Assert.Equal("path", e.Captures["path"].Text));
        Assert.Equal("CREATE", rows[2].Captures["open_option_2"].Text);
        Assert.Equal(["default:read", "read:READ", "write:WriteMode, CREATE", "unresolved:options"], rows.Select(e =>
            Assert.Single(e.Context.OperandFacts!, f => f.Role == "filesystem_mode").Value));
        Assert.Contains("effective_mode_and_successful_open", rows[3].Context.OperandFacts!.Single().RemainingChecks);
    }
}
