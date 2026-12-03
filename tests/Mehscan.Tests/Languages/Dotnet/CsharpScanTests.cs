using Mehscan.Testing;

namespace Mehscan.Dotnet.Tests;

public sealed class CsharpScanTests
{
    [Theory]
    [InlineData("if (destination.StartsWith(root, StringComparison.Ordinal)) entry.ExtractToFile(destination);", true)]
    [InlineData("if (destination.StartsWith(root, StringComparison.Ordinal) && includeEntries) entry.ExtractToFile(destination);", true)]
    [InlineData("if (!(destination.StartsWith(root, StringComparison.Ordinal))) return; entry.ExtractToFile(destination);", true)]
    [InlineData("if (!includeEntries || !destination.StartsWith(root, StringComparison.Ordinal)) return; entry.ExtractToFile(destination);", true)]
    [InlineData("if (otherDestination.StartsWith(root, StringComparison.Ordinal)) entry.ExtractToFile(destination);", false)]
    [InlineData("if (destination.StartsWith(root, StringComparison.Ordinal)) Record(); entry.ExtractToFile(destination);", false)]
    [InlineData("if (destination.StartsWith(root, StringComparison.Ordinal) || includeEntries) entry.ExtractToFile(destination);", false)]
    public void ArchiveWriteProtectionRequiresTheCheckedDestinationAndBranch(string body, bool protectedPath)
    {
        using var repo = new TestRepository();
        repo.Write("Extract.cs", $$"""
            using System;
            using System.IO;
            using System.IO.Compression;
            class Archive {
                void Record() {}
                void Extract(ZipArchiveEntry entry, ZipArchiveEntry other, string directory, bool includeEntries) {
                    var root = Path.GetFullPath(directory) + Path.DirectorySeparatorChar;
                    var destination = Path.GetFullPath(Path.Combine(root, entry.FullName));
                    var otherDestination = Path.GetFullPath(Path.Combine(root, other.FullName));
                    {{body}}
                }
            }
            """);

        var report = repo.Evidence();
        var rows = report.Evidence.OfType<DotnetEvidence>().ToDictionary(row => row.Id);
        var path = Assert.Single(report.SecurityPaths!, path => rows[path.SinkEvidenceId].RuleId == "csharp-zip-entry-extract-to-file");
        Assert.Equal("archive_entry_path", rows[path.SourceEvidenceId].Capability);
        Assert.Equal("entry.FullName", rows[path.SourceEvidenceId].Captures!["path"].Text);
        Assert.Equal(["CWE-22"], path.CweCandidates);
        var guard = Assert.Single(rows.Values, row => row.RuleId == "csharp-zip-entry-rooted-containment");
        Assert.Equal("root", guard.Captures!["base"].Text);
        if (protectedPath)
        {
            Assert.Equal("protected", path.State);
            Assert.Equal(guard.Id, Assert.Single(path.ProtectionEvidenceIds!));
        }
        else
        {
            Assert.NotEqual("protected", path.State);
            Assert.Null(path.ProtectionEvidenceIds);
        }
    }

    [Fact]
    public void LdapEncodersProtectOnlyTheMatchingSinkOperand()
    {
        using var repo = new TestRepository();
        repo.Write("DirectoryController.cs", """
            using Microsoft.AspNetCore.Mvc;
            using Microsoft.Security.Application;
            using System.DirectoryServices.Protocols;
            class DirectoryController : ControllerBase {
                [HttpGet] public void Matched([FromQuery] string input) {
                    _ = new SearchRequest(Encoder.LdapDistinguishedNameEncode(input), Encoder.LdapFilterEncode(input), SearchScope.Base);
                }
                [HttpGet] public void Swapped([FromQuery] string input) {
                    _ = new SearchRequest(Encoder.LdapFilterEncode(input), Encoder.LdapDistinguishedNameEncode(input), SearchScope.Base);
                }
                [HttpGet] public void Unrelated([FromQuery] string input, [FromQuery] string other) {
                    _ = Encoder.LdapFilterEncode(input);
                    _ = Encoder.LdapFilterEncode(other);
                    _ = new SearchRequest("ou=books", input, SearchScope.Base);
                }
                [HttpGet] public void Reassigned([FromQuery] string input) {
                    var filter = Encoder.LdapFilterEncode(input);
                    filter = input;
                    _ = new SearchRequest("ou=books", filter, SearchScope.Base);
                }
            }
            """);

        var report = repo.Evidence();
        var evidence = report.Evidence.OfType<DotnetEvidence>().ToDictionary(row => row.Id);
        var flows = report.SecurityPaths!.Where(path => path.Capability == "ldap_query")
            .ToLookup(path => evidence[path.SinkEvidenceId].EnclosingSymbol);

        Assert.Equal(2, flows["Matched"].Select(path => path.SinkEvidenceId).Distinct().Count());
        Assert.All(flows["Matched"], path =>
        {
            string capability = evidence[path.SinkEvidenceId].Captures!.ContainsKey("filter")
                ? "ldap_filter_encoding" : "ldap_distinguished_name_encoding";
            Assert.Equal("protected", path.State);
            Assert.NotEmpty(path.ProtectionEvidenceIds!);
            Assert.All(path.ProtectionEvidenceIds!, id => Assert.Equal(capability, evidence[id].Capability));
        });
        Assert.Equal(2, flows["Swapped"].Select(path => path.SinkEvidenceId).Distinct().Count());
        Assert.NotEmpty(flows["Unrelated"]);
        Assert.NotEmpty(flows["Reassigned"]);
        Assert.All(flows["Swapped"].Concat(flows["Unrelated"]).Concat(flows["Reassigned"]), path =>
        {
            Assert.Equal("propagated", path.State);
            Assert.Null(path.ProtectionEvidenceIds);
        });
    }

    [Fact]
    public void RenderedLogReviewsRequireAPathToTheMessage()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("PreviewController.cs", """
            using Microsoft.AspNetCore.Mvc;
            using Microsoft.Extensions.Logging;
            public sealed class PreviewController : ControllerBase
            {
                private readonly ILogger<PreviewController> _logger;

                [HttpGet("/preview")]
                public IActionResult Preview([FromQuery] string message, [FromQuery] string resetToken)
                {
                    _logger.LogWarning(message);
                    _logger.LogWarning(StatusMessage());
                    _logger.LogInformation("Preview reset token {ResetToken}", resetToken);
                    return Ok();
                }

                private static string StatusMessage() => "Preview prepared";
            }
            """);

        var report = source.Evidence();
        var logs = report.Evidence.OfType<DotnetEvidence>().Where(e => e.RuleId == CsharpDocument.RenderedLog).ToArray();
        Assert.Equal(2, logs.Length);
        var linked = Assert.Single(logs, e => e.Captures!["message"].Text == "message");
        Assert.Contains(report.SecurityPaths!, path => path.SinkEvidenceId == linked.Id);

        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var entries = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive"))["entries"]!.AsArray();
        var log = Assert.Single(entries, e => (string?)e?["rule_id"] == CsharpDocument.RenderedLog);
        Assert.Equal("path", (string?)log?["review_kind"]);
        Assert.Contains(entries, e => (string?)e?["rule_id"] == "csharp-sensitive-value-logging-review");
    }

    [Fact]
    public void MinimalRouteBindsItsQueryParameterToTheMatchingFileRead()
    {
        using var repo = new TestRepository();
        repo.Write("Routes.cs", """
            using Microsoft.AspNetCore.Builder;
            using Microsoft.AspNetCore.Mvc;
            using Microsoft.AspNetCore.Http;
            using System.IO;

            var builder = WebApplication.CreateBuilder(args);
            var app = builder.Build();
            app.MapGet("/manual", ([FromQuery] string document) => File.ReadAllText(document));
            app.MapGet("/index", () => File.ReadAllText("index.txt"));
            """);

        var report = repo.Evidence();
        var evidence = report.Evidence.OfType<DotnetEvidence>().ToArray();
        var parameter = Assert.Single(evidence, e => e.RuleId == "csharp-aspnet-minimal-parameter-source");
        Assert.Equal("document", parameter.Captures!["parameter"].Text);
        var reads = evidence.Where(e => e.RuleId == "csharp-filesystem-read").ToArray();
        Assert.Equal(["document", "\"index.txt\""], reads.Select(e => e.Captures!["path"].Text));
        var path = Assert.Single(report.SecurityPaths!);
        Assert.Equal("filesystem_read", path.Capability);
        Assert.Equal(parameter.Id, path.SourceEvidenceId);
        Assert.Equal(reads[0].Id, path.SinkEvidenceId);
        Assert.Equal(["source", "alias", "sink"], path.Steps.Select(step => step.Kind));
    }

    [Fact]
    public void LocalTypeDoesNotBindToSystemIo()
    {
        using var repo = new TestRepository();
        repo.Write("File.cs", """
            class File { public static string ReadAllText(string name) => name; }
            class Overview { string Load() => File.ReadAllText("sample"); }
            """);

        var report = repo.Evidence();
        Assert.Equal("scanned", Assert.Single(report.Coverage).Status);
        Assert.Empty(report.Evidence);
    }

    [Fact]
    public void ParseRecoveryKeepsAnIntactOperationAndMarksCoverage()
    {
        using var repo = new TestRepository();
        repo.Write("Overview.cs", """
            using System.IO;
            class Overview
            {
                string Index() => File.ReadAllText("outline.txt");
                void Incomplete( {
            }
            """);

        var report = repo.Evidence();
        var coverage = Assert.Single(report.Coverage);
        Assert.Equal("parse_failed", coverage.Status);
        Assert.Equal(1, coverage.EvidenceCount);
        var read = Assert.IsType<DotnetEvidence>(Assert.Single(report.Evidence));
        Assert.Equal("csharp-filesystem-read", read.RuleId);
        Assert.Equal("\"outline.txt\"", read.Captures!["path"].Text);
        Assert.Equal(4, read.Location.Start.Line);
    }

    [Fact]
    public void ProcessArgumentsAndDatabaseParametersStaySeparateFromTheirTargets()
    {
        using var repo = new TestRepository();
        repo.Write("Maintenance.cs", """
            using System.Diagnostics;
            using System.Data.SqlClient;

            class Maintenance {
                void Check(string catalog) {
                    var info = new ProcessStartInfo("dotnet");
                    info.ArgumentList.Add("--info");
                    Process.Start(info);
                    var command = new SqlCommand("SELECT name FROM catalogs WHERE name = @name");
                    command.Parameters.AddWithValue("@name", catalog);
                    command.ExecuteReader();
                }
            }
            """);

        var evidence = repo.Evidence().Evidence.OfType<DotnetEvidence>().ToArray();
        var process = Assert.Single(evidence, e => e.RuleId == "csharp-process-start-info");
        var argument = Assert.Single(evidence, e => e.RuleId == "csharp-process-argument-separation");
        Assert.Equal("\"dotnet\"", process.Captures!["command"].Text);
        Assert.Equal("info", process.Captures["start_info"].Text);
        Assert.Equal("\"--info\"", argument.Captures!["value"].Text);
        Assert.Equal("info", argument.Captures["process"].Text);
        var query = Assert.Single(evidence, e => e.RuleId == "csharp-database-query");
        var parameter = Assert.Single(evidence, e => e.RuleId == "csharp-sql-parameterization");
        Assert.Contains("@name", query.Captures!["query"].Text);
        Assert.Equal("\"@name\"", parameter.Captures!["parameter"].Text);
        Assert.Equal("catalog", parameter.Captures["value"].Text);
    }

    [Theory]
    [InlineData("Microsoft.Data.SqlClient.SqlCommand", "", true)]
    [InlineData("global::Microsoft.Data.SqlClient.SqlCommand", ", connection", true)]
    [InlineData("System.Data.SqlClient.SqlCommand", ", connection", true)]
    [InlineData("global::System.Data.SqlClient.SqlCommand", "", true)]
    [InlineData("OtherLibrary.SqlCommand", "", false)]
    public void QualifiedSqlServerConstructorsKeepTheQueryOperandAndExcludeLookalikes(string type, string extra, bool recognized)
    {
        using var repo = new TestRepository();
        repo.Write("Query.cs", $$"""
            class Query {
                object Create(object connection) => new {{type}}("SELECT 1"{{extra}});
            }
            """);
        var hits = repo.Evidence().Evidence.OfType<DotnetEvidence>().Where(e => e.RuleId == "csharp-database-query");
        if (recognized)
        {
            var hit = Assert.Single(hits);
            Assert.Equal(2, hit.Location.Start.Line);
            Assert.Equal("\"SELECT 1\"", hit.Captures!["query"].Text);
        }
        else Assert.Empty(hits);
    }

    [Fact]
    public void CsharpScanRetainsRelatedPathEvidenceWhenOnlyTheSinkLineChanges()
    {
        using var repo = new TestRepository();
        repo.Write("Preview.cs", """
            using Microsoft.AspNetCore.Builder;
            using Microsoft.AspNetCore.Mvc;
            using Microsoft.AspNetCore.Http;
            using System.IO;

            var builder = WebApplication.CreateBuilder(args);
            var app = builder.Build();
            app.MapGet("/preview", ([FromQuery] string document) =>
            {
                var text = File.ReadAllText(document);
                return text;
            });
            """);
        var report = repo.Evidence(repo.Changes("full", new ChangedFile("Preview.cs", "modified", ChangedLines: [new(10, 10)])));

        var path = Assert.Single(report.SecurityPaths!);
        var evidence = report.Evidence.OfType<DotnetEvidence>().ToArray();
        var parameter = Assert.Single(evidence, e => e.Id == path.SourceEvidenceId);
        Assert.Equal(8, parameter.Location.Start.Line);
        Assert.Equal(10, Assert.Single(evidence, e => e.Id == path.SinkEvidenceId).Location.Start.Line);
    }
}
