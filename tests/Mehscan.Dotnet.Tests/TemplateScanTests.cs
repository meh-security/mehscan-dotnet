using System.Text;
using Mehscan.Testing;

namespace Mehscan.Dotnet.Tests;

public sealed class TemplateScanTests
{
    [Theory]
    [InlineData("Card.cshtml", "@model string", "Model", "@Html.Raw(Model)", "csharp-razor-html-raw-output")]
    [InlineData("Card.razor", "@using Microsoft.AspNetCore.Components", "Caption", "@((MarkupString)Caption)", "csharp-blazor-markupstring-raw-output")]
    public void CapturesTheExplicitMarkupEscapeHatchInTheOriginalTemplate(
        string file, string header, string value, string raw, string rule)
    {
        using var repo = new TestRepository();
        string source = $"{header}\n<p>@{value}</p>\n<section>Résumé 🌱 {raw}</section>\n";
        repo.Write(file, source);

        var evidence = Assert.IsType<DotnetEvidence>(Assert.Single(repo.Evidence().Evidence));
        Assert.Equal(rule, evidence.RuleId);
        var html = evidence.Captures!["html"];
        int charIndex = source.IndexOf(value, source.IndexOf(raw, StringComparison.Ordinal), StringComparison.Ordinal);
        Assert.Equal(value, html.Text);
        Assert.Equal(file, html.Location.Path);
        Assert.Equal(3, html.Location.Start.Line);
        Assert.Equal(Encoding.UTF8.GetByteCount(source.AsSpan(0, charIndex)), html.Location.Start.ByteOffset);
    }

    [Fact]
    public void WebFormsClassifiesEncodedAndRawOutputSeparately()
    {
        using var repo = new TestRepository();
        repo.Write("Card.aspx", """
            <%@ Page Language="C#" %>
            <div><%: Request.QueryString["caption"] %></div>
            <div><%= Request.QueryString["caption"] %></div>
            """);

        var report = repo.Evidence();
        var evidence = report.Evidence.OfType<DotnetEvidence>().ToArray();
        var control = Assert.Single(evidence, e => e.RuleId == "csharp-webforms-inline-encoding-control");
        var raw = Assert.Single(evidence, e => e.RuleId == "csharp-webforms-inline-raw-output");
        Assert.Equal(2, control.Location.Start.Line);
        Assert.Equal(3, raw.Location.Start.Line);
        var path = Assert.Single(report.SecurityPaths!);
        Assert.Equal("html_output", path.Capability);
        Assert.Equal(raw.Id, path.SinkEvidenceId);
        Assert.NotEqual(control.Id, path.SinkEvidenceId);
    }

    [Fact]
    public void CommentedRazorMarkupDoesNotProduceEvidence()
    {
        using var repo = new TestRepository();
        repo.Write("Card.cshtml", """
            @model string
            @* <p>@Html.Raw(Model)</p> *@
            <p>@Model</p>
            """);

        Assert.Empty(repo.Evidence().Evidence);
    }
}
