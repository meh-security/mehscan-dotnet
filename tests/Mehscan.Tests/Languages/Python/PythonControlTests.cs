using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonControlTests
{
    [Fact]
    public void AppliesOnlyControlsThatCoverTheExactOperandAndExecutionBranch()
    {
        using var source = new TestRepository();
        source.Write("views.py", """
            import os.path as paths
            from django.http import HttpRequest, HttpResponse
            from django.shortcuts import redirect
            from django.utils.html import format_html
            from django.utils.http import url_has_allowed_host_and_scheme as allowed
            from urllib.parse import urlsplit
            import requests

            def render(incoming: HttpRequest):
                name = incoming.GET["name"]
                return HttpResponse(format_html("{}", name))

            def forward(incoming: HttpRequest):
                target = incoming.GET["return_to"]
                if not allowed(target, allowed_hosts={"local.example"}, require_https=True):
                    raise ValueError()
                return redirect(target)

            def visit(incoming: HttpRequest):
                base = paths.realpath("/srv/files")
                path = paths.realpath(paths.join(base, incoming.GET["name"]))
                if paths.commonpath([base, path]) == base:
                    return open(path, "rb")

            def missing_branch(incoming: HttpRequest):
                base = paths.realpath("/srv/files")
                path = paths.realpath(paths.join(base, incoming.GET["name"]))
                if paths.commonpath([base, path]) == base:
                    record()
                return open(path, "rb")

            def fetch(incoming: HttpRequest):
                endpoint = incoming.GET["target"]
                parsed = urlsplit(endpoint)
                if parsed.scheme == "https" and parsed.hostname in {"api.example"}:
                    return requests.get(endpoint, allow_redirects=False)

            def fetch_redirects(incoming: HttpRequest):
                endpoint = incoming.GET["target"]
                parsed = urlsplit(endpoint)
                if parsed.scheme == "https" and parsed.hostname in {"api.example"}:
                    return requests.get(endpoint)
            """);
        var report = source.Evidence();
        var evidence = report.Evidence.OfType<PythonEvidence>().ToDictionary(row => row.Id);
        Assert.Equal(6, report.SecurityPaths!.Length);
        var proved = report.SecurityPaths!.Where(path => path.State == "protected").ToArray();
        Assert.Equal(["filesystem_read", "html_output", "redirect"], proved.Select(path => path.Capability).Order());
        foreach (var path in proved)
        {
            string id = Assert.Single(path.ProtectionEvidenceIds!);
            Assert.Contains(path.Steps, step => step.Kind == "protection" && step.EvidenceId == id);
            Assert.Contains(evidence[id].Kind, new[] { "sanitizer", "validation" });
        }
        Assert.Equal(["fetch", "fetch_redirects", "missing_branch"], report.SecurityPaths!.Where(path => path.State == "propagated")
            .Select(path => evidence[path.SinkEvidenceId].EnclosingSymbol).Order());
        var network = evidence.Values.Where(row => row.Capability == "outbound_network_request").ToArray();
        Assert.Equal(2, network.Length);
        Assert.All(network, row =>
        {
            var validation = Assert.Single(row.Context.OperandFacts!, fact => fact.Role == "endpoint");
            Assert.Equal("HTTPS scheme and literal hostname allowlist", validation.Value);
            Assert.Contains("client_url_parsing", validation.RemainingChecks);
            Assert.Equal(row.EnclosingSymbol == "fetch_redirects", validation.RemainingChecks.Contains("redirect_targets"));
        });
    }
}
