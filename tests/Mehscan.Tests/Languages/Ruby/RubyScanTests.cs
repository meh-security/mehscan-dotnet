using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Ruby.Tests;

public sealed class RubyScanTests
{
    [Fact]
    public void RailsAncestryAcrossFilesBindsTheExactParameterAndFileOperand()
    {
        using var repo = new TestRepository();
        repo.Write("lib/web/application_controller.rb", """
            class ApplicationController < ActionController::Base
            end
            """);
        repo.Write("app/controllers/manuals_controller.rb", """
            class ManualsController < ApplicationController
              def show
                send_file(params[:edition])
              end
            end
            """);
        repo.Write("lib/manuals.rb", """
            class Manuals
              def show
                send_file(params[:edition])
              end
            end
            """);

        var report = repo.Evidence(workers: 2);
        var evidence = report.Evidence.OfType<RubyEvidence>().ToArray();
        var source = Assert.Single(evidence, e => e.RuleId == "ruby-rails-request-parameter");
        var sink = Assert.Single(evidence, e => e.RuleId == "ruby-rails-send-file");
        Assert.Equal("params[:edition]", source.Captures!["field"].Text);
        Assert.Equal("params[:edition]", sink.Captures!["path"].Text);
        Assert.All(evidence, e => Assert.Equal("app/controllers/manuals_controller.rb", e.Location.Path));
        var path = Assert.Single(report.SecurityPaths!);
        Assert.Equal(source.Id, path.SourceEvidenceId);
        Assert.Equal(sink.Id, path.SinkEvidenceId);

        var selected = new ChangedFile("app/controllers/manuals_controller.rb", "modified");
        var impact = repo.Evidence(repo.Changes("impact", selected), workers: 2);
        Assert.Equal(selected.Path, Assert.Single(impact.Coverage).Path);
        Assert.Equal(evidence.Select(e => e.Id), impact.Evidence.OfType<RubyEvidence>().Select(e => e.Id));
        Assert.Equal(path.Id, Assert.Single(impact.SecurityPaths!).Id);
        Assert.Empty(repo.Evidence(repo.Changes("files", selected)).Evidence);
    }

    [Fact]
    public void SavedRubyReviewCitesExactHelpersForTheOperand()
    {
        using var repo = new TestRepository();
        using var artifacts = new TestRepository();
        repo.Write("app/controllers/catalog_controller.rb", """
            class CatalogController < ActionController::Base
              def show
                redirect_to catalog_location, allow_other_host: true
              end

              def local
                catalog_location = 'https://catalog.example.test/archive'
                redirect_to catalog_location, allow_other_host: true
              end

              def ambiguous
                redirect_to duplicate_location, allow_other_host: true
              end

              private

              def catalog_location
                format_url(selected_attachment)
              end

              def selected_attachment
                @catalog.attachment
              end

              def duplicate_location
                'https://catalog.example.test/archive'
              end

              def duplicate_location
                'https://catalog.example.test/current'
              end
            end
            """);
        repo.Write("app/controllers/unrelated_controller.rb", """
            class UnrelatedController < ActionController::Base
              def selected_attachment
                @other_attachment
              end
            end
            """);

        var observations = repo.Reviews()["observation_reviews"]!.AsArray();
        Assert.Equal(3, observations.Count);
        JsonArray Facts(JsonNode? row) => row!["facts"]!.AsArray();
        var withHelpers = Assert.Single(observations, row =>
            Facts(row).Any(f => (string?)f!["role"] == "helper_definition_context"));
        var helpers = Facts(withHelpers).Where(f => (string?)f!["role"] == "helper_definition_context").ToArray();
        Assert.Equal(["catalog_location", "selected_attachment"], helpers.Select(f => (string?)f!["symbol"]));
        Assert.All(helpers, f => Assert.Equal("app/controllers/catalog_controller.rb", (string?)f!["location"]!["path"]));
        Assert.Contains("@catalog.attachment", (string)helpers[1]!["excerpt"]!);

        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(repo.Root, inventory, false, null, null, null, out _);
        Assert.Empty(ReviewBundles.InventoryList(inventory, new(Selection: "value"))["entries"]!.AsArray());
        var entry = Assert.Single(ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive"))["entries"]!.AsArray(),
            row => (string?)row!["symbol"] == "show");
        string output = Path.Combine(artifacts.Root, "run");
        ReviewBundles.BuildRun(repo.Root, output, 6, false, 128_000, 5, null,
            new(Inventory: inventory, ReviewIds: [(string)entry!["review_id"]!]), null);
        string request = File.ReadAllText(Assert.Single(Directory.GetFiles(Path.Combine(output, "requests"), "*.json")));
        Assert.Contains("helper_definition_context", request);
        Assert.Contains("def catalog_location", request);
        Assert.Contains("def selected_attachment", request);
    }

    [Theory]
    [InlineData("require 'open3'\ncommand = 'ruby'\nOpen3.capture2(\"#{command} -v\")", true)]
    [InlineData("require 'open3'\nOpen3.capture2('ruby', '-v')", false)]
    [InlineData("command = 'ruby'\nOpen3.capture2(\"#{command} -v\")\nrequire 'open3'", false)]
    [InlineData("require 'open3'\nmodule Open3; def self.capture2(value); value; end; end\ncommand = 'ruby'\nOpen3.capture2(\"#{command} -v\")", false)]
    public void Open3RequiresTheLibraryBindingAndStringCallShape(string code, bool expected)
    {
        using var repo = new TestRepository();
        repo.Write("tasks.rb", code);

        var report = repo.Evidence();
        Assert.Equal("scanned", Assert.Single(report.Coverage).Status);
        var operations = report.Evidence.OfType<RubyEvidence>().Where(e => e.RuleId == "ruby-open3-command-string");
        if (expected)
            Assert.Equal("\"#{command} -v\"", Assert.Single(operations).Captures!["command"].Text);
        else
            Assert.Empty(operations);
    }

    [Fact]
    public void RubyBatchReportsUnreadableAndRecoveredInputsWithoutLosingValidFiles()
    {
        using var repo = new TestRepository();
        repo.Write("valid.rb", "class Sky; end");
        repo.Write("unfinished.rb", "def unfinished(");
        File.WriteAllBytes(repo.Write("invalid.rb", ""), [0xff]);

        var report = repo.Evidence(workers: 3);
        Assert.Equal(
            [("invalid.rb", "unreadable"), ("unfinished.rb", "parse_failed"), ("valid.rb", "scanned")],
            report.Coverage.Select(file => (file.Path, file.Status)));
    }
}
