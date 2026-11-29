using Mehscan.Testing;

namespace Mehscan.Rust.Tests;

public sealed class RustScanTests
{
    [Fact]
    public void BindsImportedExtractorsToSqlAndKeepsUnknownQueryShapeForComprehensive()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("catalogue.rs", """
            use axum::extract::{Query as WebQuery};
            use sqlx::query as db_query;

            async fn list(WebQuery(title): WebQuery<String>) {
                let ordering = format!("select name from books order by {title}");
                let _ = db_query(&ordering);
                let _ = db_query(r#"select name from books where title = $1"#).bind(title);
            }
            fn external_query(query_provider: fn() -> String) {
                let q = query_provider();
                let _ = db_query(&q);
            }
            mod local {
                struct Query<T>(T);
                fn fake_query(_: &str) {}
                fn list(Query(title): Query<String>) {
                    fake_query(&title);
                }
            }
            """);

        var result = source.Evidence();
        var rows = result.Evidence.OfType<RustEvidence>().ToArray();
        var input = Assert.Single(rows, e => e.RuleId == "rust-axum-request-extractor");
        Assert.Equal("title", input.Captures!["parameter"].Text);
        var sinks = rows.Where(e => e.Kind == "sink" && e.Capability == "database_query").ToArray();
        Assert.Equal(3, sinks.Length);
        Assert.Contains(result.SecurityPaths!, p => p.SourceEvidenceId == input.Id && p.SinkEvidenceId == sinks[0].Id && p.State == "propagated");
        Assert.Contains(sinks[1].Context.OperandFacts!, f => f.RemainingChecks.Contains(RustDocument.FixedSqlProof));

        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        Assert.Single(ReviewBundles.InventoryList(inventory, new(Selection: "value", Cwe: "CWE-89"))["entries"]!.AsArray());
        var remaining = ReviewBundles.InventoryList(inventory, new(Selection: "deferred", Cwe: "CWE-89"))["entries"]!.AsArray();
        Assert.Single(remaining);
        Assert.Equal("external_query", (string?)remaining[0]?["symbol"]);
    }

    [Fact]
    public void ResolvesCargoModuleFieldsAndLeavesSameNameApisAndTestModulesOut()
    {
        using var source = new TestRepository();
        source.Write("Cargo.toml", """
            [package]
            name = "catalogue"
            version = "0.1.0"
            """);
        source.Write("src/lib.rs", """
            #[path = "storage.rs"]
            mod persistence;
            #[cfg(test)]
            mod preview;
            use crate::persistence::Store;

            fn lookup(store: &Store, query: &str) {
                store.connection.query(query, &[]);
            }
            struct Other;
            fn unrelated(connection: &Other, query: &str) {
                connection.query(query, &[]);
            }
            """);
        source.Write("src/storage.rs", """
            use postgres::Client as Database;
            pub struct Store { pub connection: Database }
            """);
        source.Write("src/preview.rs", """fn example() { let _ = std::fs::read("preview.txt"); }""");

        var production = source.Evidence(workers: 4);
        var query = Assert.Single(production.Evidence.OfType<RustEvidence>(), e => e.RuleId == "rust-database-query");
        Assert.Equal("lookup", query.EnclosingSymbol);
        Assert.Equal("store.connection", query.Captures!["database"].Text);
        Assert.Contains(production.Coverage, f => f is { Path: "src/preview.rs", Status: "ignored" });
        Assert.DoesNotContain(production.Evidence.OfType<RustEvidence>(), e => e.Location.Path == "src/preview.rs");
        Assert.Contains(source.Evidence(includeTests: true).Evidence.OfType<RustEvidence>(), e => e.Location.Path == "src/preview.rs");
    }

    [Fact]
    public void SeparatesSdkConstructionFromDispatchAndIgnoresLocalLookalikes()
    {
        using var source = new TestRepository();
        source.Write("operations.rs", """
            use reqwest::Client as Network;
            use std::process::Command as Process;

            async fn publish(client: &Network, second: &Network, target: &str) {
                let request = client.get(target);
                let _unused = second.get("https://example.test/status");
                request.send().await;
                Process::new("formatter").arg("metadata").status();
            }
            struct Request;
            fn local(owner: Request, destination: &str) {
                owner.get(destination).send();
            }
            """);

        var evidence = source.Evidence().Evidence.OfType<RustEvidence>().ToArray();
        Assert.Equal(2, evidence.Count(e => e is { RuleId: "rust-outbound-http", Kind: "resource" }));
        var dispatch = Assert.Single(evidence, e => e.RuleId == "rust-reqwest-request-dispatch");
        Assert.Equal("target", dispatch.Captures!["endpoint"].Text);
        string requestId = Assert.Single(dispatch.RelatedEvidence!);
        Assert.Contains(evidence, e => e.Id == requestId && e.Captures?["endpoint"].Text == "target");
        var process = Assert.Single(evidence, e => e is { RuleId: "rust-process-execution", Kind: "sink" });
        Assert.Equal("\"formatter\"", process.Captures!["executable"].Text);
    }

    [Fact]
    public void SuppressesLiteralTlsOptOutWhilePreservingAnUnresolvedSetting()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("config.rs", """
            fn incomplete() {
                let _ = reqwest::Client::builder().danger_accept_invalid_certs("false");
            }
            fn fixed() {
                let _ = reqwest::Client::builder().danger_accept_invalid_certs(false);
            }
            """);

        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var reviews = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive"))["entries"]!.AsArray();
        Assert.Equal("incomplete", (string?)Assert.Single(reviews)?["symbol"]);
    }

    [Fact]
    public void ReviewQuestionsRetainTypedOperandsAndDoNotAppearInRawScan()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("reader.rs", """
            use std::vec::Vec as Buffer;
            fn materialize(bytes: &[u8], length: usize) {
                let mut output: Buffer<u8> = Buffer::new();
                output.reserve(length);
                let _ = bytes[0];
                let _ = Buffer::<u8>::with_capacity(length);
            }
            """);

        Assert.Empty(source.Evidence().Evidence.OfType<RustEvidence>());
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var reviews = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive"))["entries"]!.AsArray();
        Assert.Equal(3, reviews.Count);
        Assert.Equal(2, reviews.Count(e => (string?)e?["rule_id"] == "rust-allocation-extent-review"));
        Assert.Contains(reviews, e => (string?)e?["rule_id"] == "rust-input-slice-boundary-review");
    }
}
