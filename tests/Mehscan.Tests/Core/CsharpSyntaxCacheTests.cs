using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class CsharpSyntaxCacheTests
{
    [Fact]
    public void CachedSyntaxKeepsFullInventoryAndCurrentCrossFileBindings()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        const string contract = """
            using System.ServiceModel;
            [ServiceContract] public interface ICatalog {
                [OperationContract] string Describe(string label);
            }
            """;
        source.Write("Contract.cs", contract);
        string implementation = source.Write("Catalog.cs", """
            public class Catalog : ICatalog {
                public string Describe(string label) => label;
            }
            """);
        source.Write("Incomplete.cs", "public class Incomplete { public string Name => ; }");
        string cache = Path.Combine(artifacts.Root, "syntax");

        var baseline = CheckInventory("baseline", 0, 3);
        Assert.True(HasRpcBinding(baseline));
        CheckInventory("unchanged", 3, 0);

        source.Write("Contract.cs", contract.Replace("[OperationContract] ", "", StringComparison.Ordinal));
        var changed = CheckInventory("changed", 2, 1);
        Assert.False(HasRpcBinding(changed));

        File.Move(implementation, Path.Combine(source.Root, "Renamed.cs"));
        File.Delete(Path.Combine(source.Root, "Incomplete.cs"));
        var moved = CheckInventory("moved", 2, 0);
        Assert.Contains(moved["scan"]!["coverage"]!["files"]!.AsArray(), f => (string?)f?["path"] == "Renamed.cs");
        Assert.DoesNotContain(moved["scan"]!["coverage"]!["files"]!.AsArray(),
            f => (string?)f?["path"] is "Catalog.cs" or "Incomplete.cs");

        foreach (string entry in Directory.GetFiles(cache, "*.rows", SearchOption.AllDirectories))
        {
            using var stream = File.Open(entry, FileMode.Open, FileAccess.ReadWrite);
            stream.Seek(-1, SeekOrigin.End);
            int last = stream.ReadByte();
            stream.Seek(-1, SeekOrigin.End);
            stream.WriteByte((byte)(last ^ 1));
        }
        CheckInventory("repaired", 0, 2);
        CheckInventory("after-repair", 2, 0);

        JsonNode CheckInventory(string stage, int hits, int parses)
        {
            string incremental = Path.Combine(artifacts.Root, stage);
            string clean = incremental + "-clean";
            var result = ReviewBundles.CreateInventory(source.Root, incremental, false, null, null, null, out _, syntaxCachePath: cache);
            ReviewBundles.CreateInventory(source.Root, clean, false, null, null, null, out _);
            var stats = result["syntax_cache"]!;
            Assert.True((bool)stats["available"]!);
            Assert.Equal(hits, (int?)stats["hits"]);
            Assert.Equal(parses, (int?)stats["parses"]);
            foreach (string name in new[] { "inventory.json", "scan-cache.json", "overview.json" })
                Assert.Equal(File.ReadAllText(Path.Combine(clean, name)), File.ReadAllText(Path.Combine(incremental, name)));
            return JsonNode.Parse(File.ReadAllText(Path.Combine(incremental, "scan-cache.json")))!;
        }

        static bool HasRpcBinding(JsonNode inventory) => inventory["scan"]!["evidence"]!.AsArray()
            .Any(e => (string?)e?["rule_id"] == "csharp-wcf-operation-parameter-source");
    }
}
