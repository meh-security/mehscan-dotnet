using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class ChangedScopeTests
{
    [Fact]
    public void ExplicitListNormalizesPathsDeduplicatesAndIgnoresComments()
    {
        using var repo = new TestRepository();
        string source = repo.Write("src/a.cs", "class A {}");
        string list = repo.Write("selected.txt", $"# changed files\n  src/a.cs \n{source}\nsrc/deleted.cs\n");

        var snapshot = ChangedSnapshot.FromList(repo.Root, list);
        Assert.Collection(snapshot.Files,
            file => { Assert.Equal("src/a.cs", file.Path); Assert.Equal("unknown", file.Status); },
            file => { Assert.Equal("src/deleted.cs", file.Path); Assert.Equal("deleted", file.Status); });
    }

    [Fact]
    public void ExplicitListRejectsEscapingPaths()
    {
        using var repo = new TestRepository();
        string list = repo.Write("selected.txt", "../outside.ts\n");
        Assert.Throws<ArgumentException>(() => ChangedSnapshot.FromList(repo.Root, list));
    }

    [Fact]
    public void FingerprintIsIndependentOfCheckoutAndChangesWithBytes()
    {
        using var first = new TestRepository();
        using var second = new TestRepository();
        first.Write("src/latest.ts", "export const label = 'original';");
        second.Write("src/latest.ts", "export const label = 'original';");
        var changed = new ChangedFile("src/latest.ts", "modified", ChangedLines: [new(1, 1)]);

        var left = first.Changes("full", changed).Snapshot;
        Assert.Equal(left.Fingerprint, second.Changes("full", changed).Snapshot.Fingerprint);
        second.Write("src/latest.ts", "export const label = 'replacement';");
        Assert.NotEqual(left.Fingerprint, second.Changes("full", changed).Snapshot.Fingerprint);
    }

    [Theory]
    [InlineData("full", "changed_locations", "full_scan_changed_results")]
    [InlineData("files", "changed_files", "changed_files_only")]
    [InlineData("impact", "impact_scope", "changed_and_bounded_dependents")]
    public void ScopeReportsItsPolicyAndIncludesTheRequestedFile(string mode, string policy, string strategy)
    {
        using var repo = new TestRepository();
        repo.Write("ui/view.ts", "export const title = 'Current';");
        repo.Write("ui/peer.ts", "export const title = 'Sibling';");
        repo.Write("docs/other.ts", "export const title = 'Unrelated';");
        var request = repo.Changes(mode, new ChangedFile("ui/view.ts", "modified"));
        var report = repo.Evidence(request);
        var scope = Assert.IsType<ImpactScope>(report.ImpactScope);

        Assert.Equal(policy, scope.ResultPolicy);
        Assert.Equal(strategy, scope.Strategy);
        string[] expected = mode switch
        {
            "full" => ["docs/other.ts", "ui/peer.ts", "ui/view.ts"],
            "files" => ["ui/view.ts"],
            _ => ["ui/peer.ts", "ui/view.ts"]
        };
        Assert.Equal(expected, report.Coverage.Select(file => file.Path));
    }

    [Fact]
    public void ChangedLocationsMatchByPathAndOverlappingLineRange()
    {
        using var repo = new TestRepository();
        const string ranged = "src/ranged.cs", whole = "src/whole.cs", other = "src/other.cs";
        foreach (string path in new[] { ranged, whole, other })
            repo.Write(path, "class A {\n    int first;\n    int second;\n}\n");
        var files = repo.Repository.Discover();
        var request = repo.Changes("full", new(ranged, "modified", ChangedLines: [new(3, 3)]), new(whole, "modified"));
        var context = new ScanContext(files, request.Plan([.. files]), 1, false, null);

        Assert.True(context.MatchesChangedScope(At(ranged, 2, 3)));
        Assert.False(context.MatchesChangedScope(At(ranged, 1, 2)));
        Assert.True(context.MatchesChangedScope(At(whole, 1, 2)));
        Assert.False(context.MatchesChangedScope(At(other, 3, 3)));

        static Location At(string path, int start, int end) => new(path, new(start, 1, 0), new(end, 1, 0));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FullDiffFormatsKeepChangedPathsAndTheirEvidence(bool useLineRange)
    {
        using var repo = new TestRepository();
        const string changed = "DirectoryController.cs";
        repo.Write(changed, """
            using Microsoft.AspNetCore.Mvc;
            using Microsoft.Security.Application;
            using System.DirectoryServices.Protocols;
            class DirectoryController : ControllerBase {
                [HttpGet] public void Read([FromQuery] string input) {
                    var filter = Encoder.LdapFilterEncode(input);
                    _ = new SearchRequest("ou=books", filter, SearchScope.Base);
                }
            }
            """);
        repo.Write("Context.kt", """fun date() = java.lang.Runtime.getRuntime().exec("date")""");
        var changes = repo.Changes("full", new ChangedFile(changed, "modified",
            ChangedLines: useLineRange ? [new(7, 7)] : null));
        var raw = Scanner.Evidence(repo.Repository, false, 1, changes, deferLocationFilter: true);
        var evidenceReport = Assert.IsType<JsonObject>(ScanReport.ProjectChangedEvidence(raw));
        var report = repo.Scan(changes);

        var evidence = report["evidence"]!.AsArray();
        Assert.Equal(evidence.ToJsonString(), evidenceReport["evidence"]!.ToJsonString());
        Assert.DoesNotContain(evidence, row => (string?)row?["location"]?["path"] == "Context.kt");
        var paths = Assert.IsType<JsonArray>(report["security_paths"]);
        Assert.Equal(paths.ToJsonString(), evidenceReport["security_paths"]!.ToJsonString());
        var path = Assert.Single(paths)!;
        Assert.Equal("protected", (string?)path["state"]);
        var ids = evidence.Select(row => (string)row!["id"]!).ToHashSet(StringComparer.Ordinal);
        Assert.Contains((string)path["source_evidence_id"]!, ids);
        Assert.Contains((string)path["sink_evidence_id"]!, ids);
        var protections = Assert.IsType<JsonArray>(path["protection_evidence_ids"]);
        Assert.NotEmpty(protections);
        Assert.All(protections, id => Assert.Contains((string)id!, ids));
    }

    [Theory]
    [InlineData("deleted", "full_fallback")]
    [InlineData("renamed", "full_fallback")]
    public void RemovingOrRenamingAFileExpandsImpactToTheFullScan(string status, string strategy)
    {
        using var repo = new TestRepository();
        repo.Write("src/current.ts", "export const title = 'Current';");
        var scope = Assert.IsType<ImpactScope>(repo.Evidence(repo.Changes("impact",
            new ChangedFile("src/removed.ts", status))).ImpactScope);
        Assert.Equal(strategy, scope.Strategy);
        Assert.Equal("all", scope.ResultPolicy);
        Assert.True(scope.FullScan);
    }
}
