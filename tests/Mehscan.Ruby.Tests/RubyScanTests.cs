using Mehscan.Testing;

namespace Mehscan.Ruby.Tests;

public sealed class RubyScanTests
{
    [Fact]
    public void RailsAncestryAcrossFilesBindsTheExactParameterAndFileOperand()
    {
        using var repo = new TestRepository();
        repo.Write("app/controllers/application_controller.rb", """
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
