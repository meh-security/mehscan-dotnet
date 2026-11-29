using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Rust.Tests;

public sealed class RustModuleConfigurationTests
{
    private const string Query = "pub fn record(query: &str) { sqlx::query(query); }";

    [Fact]
    public void ResolvesRawNamesAndKeepsTransformedModulePathsUncertain()
    {
        using var repo = new TestRepository();
        repo.Write("Cargo.toml", "[package]\nname = \"applicability\"\n");
        repo.Write("src/lib.rs", """
            #[cfg(feature = "audit")]
            mod r#type;
            #[vendor::transform]
            mod rewritten;
            #[cfg_attr(feature = "layout", path = "alternate.rs")]
            mod layout;
            """);
        repo.Write("src/type.rs", Query);
        repo.Write("src/rewritten.rs", "#[cfg(feature = \"local\")]\n" + Query);
        repo.Write("src/layout.rs", Query);
        repo.Write("src/alternate.rs", Query);

        var scan = repo.Scan();
        var configurations = scan["coverage"]!["source_configurations"]!;
        var observations = Queries(scan).ToDictionary(
            item => (string)item["location"]!["path"]!, item => (string)item["context"]!["availability"]!["state"]!);
        Assert.Equal(4, observations.Count);
        foreach (var (path, state) in observations)
        {
            Assert.Equal(path == "src/type.rs" ? "conditional" : "unknown", state);
            Assert.Equal(state, (string?)configurations[path]?["availability"]?["state"]);
        }
    }

    [Fact]
    public void ContinuesAfterDetailLimitAndLetsDefinitiveModuleRoutesDecide()
    {
        using var repo = new TestRepository();
        repo.Write("Cargo.toml", "[package]\nname = \"deep_routes\"\n");
        repo.Write("src/lib.rs", "#[path = \"layer1.rs\"] mod next;");
        for (int i = 1; i < 72; i++)
            repo.Write($"src/layer{i}.rs", $"#[cfg(feature = \"layer{i}\")] #[path = \"layer{i + 1}.rs\"] mod next;");
        const string leaf = "src/layer72.rs";
        repo.Write(leaf, Query);

        var unknown = repo.Scan();
        var evidence = Assert.Single(Queries(unknown));
        Assert.Equal("unknown", (string?)evidence["context"]?["availability"]?["state"]);
        Assert.NotEmpty(evidence["context"]!["configuration_dependencies"]!.AsArray());

        repo.Write("src/layer71.rs", "#[cfg(any())] #[path = \"layer72.rs\"] mod next;");
        var excluded = repo.Scan();
        Assert.Empty(Queries(excluded));
        var configuration = excluded["coverage"]!["source_configurations"]![leaf]!;
        Assert.Equal("excluded", (string?)configuration["availability"]?["state"]);
        var deciding = Assert.Single(configuration["dependencies"]!.AsArray())!["declaration"]!;
        Assert.Equal("#[cfg(any())]", (string?)deciding["text"]);
        Assert.Equal("src/layer71.rs", (string?)deciding["location"]?["path"]);

        repo.Write("src/main.rs", "#[path = \"layer72.rs\"] mod next; fn main() {}");
        var available = repo.Scan();
        Assert.Equal("always", (string?)Assert.Single(Queries(available))["context"]?["availability"]?["state"]);
        Assert.Null(available["coverage"]!["source_configurations"]![leaf]);
    }

    private static IEnumerable<JsonObject> Queries(JsonObject scan) =>
        scan["evidence"]!.AsArray().OfType<JsonObject>().Where(item => (string?)item["rule_id"] == "rust-database-query");
}
