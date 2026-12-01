using System.Text.Json.Nodes;
using AstGrep;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class ScanContractTests
{
    [Fact]
    public void MixedScanIsDeterministicAndReportsUnsupportedAnalysis()
    {
        using var repo = new TestRepository();
        repo.Write("z.cs", "using System.IO; class Store { string Read() => File.ReadAllText(\"index.txt\"); }");
        repo.Write("a.ts", "export function show(value: string) { document.body.innerHTML = value; }");
        repo.Write("m.c", "void display(void) { printf(\"%s\", \"ready\"); }");
        repo.Write("page.php", "<?php echo 'ready';");
        repo.Write("plain.rb", "class Catalog; end");
        repo.Write("reader.py", "import pickle\npickle.loads(payload)\n");
        repo.Write("unsupported.kt", "fun label() = \"ready\"");
        repo.Write("view.cshtml", "@model string\n@Html.Raw(Model)\n");

        var scan = repo.Scan(workers: 1);
        Assert.True(JsonNode.DeepEquals(scan, repo.Scan(workers: 4)));
        Assert.Equal("2.1", (string?)scan["schema_version"]);
        var coverage = scan["coverage"]!["files"]!.AsArray();
        Assert.Equal(8, coverage.Count);
        var unsupported = Assert.Single(coverage, row => (string?)row?["path"] == "unsupported.kt")!;
        Assert.Equal("ignored", (string?)unsupported["status"]);
        Assert.Contains("source analysis unavailable", (string?)unsupported["reason"]);
        var rules = scan["evidence"]!.AsArray().Select(e => (string?)e?["rule_id"]);
        Assert.Equal(
            ["typescript-browser-dom-html-output", "c-format-string-output", "php-html-output", "python-pickle-deserialization",
                "csharp-razor-html-raw-output", "csharp-filesystem-read"],
            rules);
    }

    [Fact]
    public void DiscoveryExcludesTestCodeUnlessItIsRequested()
    {
        using var repo = new TestRepository();
        repo.Write("app/view.ts", "export function render(value: string) { document.body.innerHTML = value; }");
        repo.Write("app/view.test.ts", "export function helper(value: string) { document.body.innerHTML = value; }");
        repo.Write("node_modules/pkg/index.js", "document.body.innerHTML = location.hash;");

        Assert.Equal(["app/view.ts"], repo.Evidence().Coverage.Select(row => row.Path));
        Assert.Equal(["app/view.test.ts", "app/view.ts"], repo.Evidence(includeTests: true).Coverage.Select(row => row.Path));
    }

    [Fact]
    public void StructuralQueryUsesRepositoryPathsAndOriginalCaptureText()
    {
        using var repo = new TestRepository();
        repo.Write("src/label.ts", "const first = 'é';\nformatLabel('tree');\n");

        var query = Queries.Structural(repo.Repository, "src/label.ts", Language.Typescript, "formatLabel($TEXT)", limit: 3);
        var match = Assert.Single(query.Results);
        Assert.Equal("formatLabel('tree')", match.Text);
        Assert.Equal("src/label.ts", match.Location.Path);
        Assert.Equal(2, match.Location.Start.Line);
        Assert.False(query.Truncated);
    }

    [Fact]
    public void CandidateReportPreservesIdentitiesAndPointsBackToEvidence()
    {
        using var repo = new TestRepository();
        repo.Write("preview.js", "document.body.innerHTML = window.location.hash;");
        var scan = repo.Scan();
        var path = Assert.Single(scan["security_paths"]!.AsArray())!;
        var candidate = Assert.Single(ScanCandidates.Build(scan)["candidates"]!.AsArray())!;

        Assert.Equal((string?)path["source_evidence_id"], (string?)candidate["source"]?["id"]);
        Assert.Equal((string?)path["sink_evidence_id"], (string?)candidate["sink"]?["id"]);
        Assert.Equal("html_output", (string?)candidate["capability"]);
        Assert.Equal(path["steps"]!.AsArray().Count, candidate["steps"]!.AsArray().Count);
    }
}
