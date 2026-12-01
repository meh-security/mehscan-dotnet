using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonPrimitiveTests
{
    [Fact]
    public void TracesBoundFileModesAndHttpResponsesWithoutMatchingLookalikes()
    {
        using var source = new TestRepository();
        source.Write("app.py", """
            from flask import Flask, request, redirect as go
            from pathlib import Path as LocalPath
            import os.path as paths
            import httpx
            from starlette.responses import HTMLResponse

            app = Flask(__name__)

            @app.post("/asset/<name>")
            def asset(name):
                relative = paths.join("/srv/assets", name)
                file = LocalPath(relative)
                mode = "r+"
                file.open(mode)
                httpx.Client(verify=False)
                return go(request.form.get("next"))

            @app.get("/plain")
            def plain():
                return HTMLResponse(request.args["contents"], media_type="text/plain")

            @app.get("/html")
            def html():
                return HTMLResponse(request.args["contents"])

            @app.get("/implicit")
            def implicit():
                return f"<p>{request.args['contents']}</p>"

            def helper():
                return f"<p>{request.args['contents']}</p>"

            def opaque(obj):
                obj.open("r")
                obj.redirect("somewhere")
                obj.get(verify=False)

            def read(path, encoding):
                return open(path, "r" if encoding else "rb")

            def guarded(path, mode):
                if mode not in {"r", "rt", "rb"}:
                    raise ValueError(mode)
                return open(path, mode)

            def unchecked(path, mode, other):
                if other not in {"r", "rb"}:
                    raise ValueError(other)
                return open(path, mode)
            """);
        var report = source.Evidence();
        var evidence = report.Evidence.OfType<PythonEvidence>().ToArray();
        Assert.Equal(["asset", "read", "guarded"], evidence.Where(e => e.Capability == "filesystem_read").Select(e => e.EnclosingSymbol));
        Assert.Equal("r+", ((StringLiteral)Assert.Single(evidence, e => e.Capability == "filesystem_write").Context.Literals!["mode"].Value!).Value);
        Assert.Equal(["html", "implicit"], evidence.Where(e => e.RuleId == "python-html-output").Select(e => e.EnclosingSymbol));
        Assert.Equal("httpx.Client", Assert.Single(evidence, e => e.Capability == "tls_configuration").SymbolResolution!.Canonical);
        Assert.Equal(["filesystem_read", "filesystem_write", "html_output", "html_output", "redirect"], report.SecurityPaths!.Select(p => p.Capability).Order());
        Assert.All(report.SecurityPaths!.Where(p => p.Capability.StartsWith("filesystem_", StringComparison.Ordinal)),
            path => Assert.Equal("propagated", path.State));
    }

    [Fact]
    public void SeparatesProvenParserPolicyFromUnresolvedLoaders()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("app.py", """
            from flask import request
            from django.http import HttpRequest
            from yaml import load as decode, UnsafeLoader, SafeLoader
            from xml.dom.pulldom import parseString
            from xml.sax import make_parser
            from xml.sax.handler import feature_external_ges

            def records(loader):
                body = request.data
                decode(body, UnsafeLoader)
                decode(body, Loader=loader)
                decode(body, Loader=SafeLoader)

            def fragments(incoming: HttpRequest):
                parser = make_parser()
                parser.setFeature(feature_external_ges, True)
                parseString(incoming.body.decode("utf-8"), parser=parser)
                parser.setFeature(feature_external_ges, False)
                parseString(request.data, parser=parser)
            """);
        var report = source.Evidence();
        var evidence = report.Evidence.OfType<PythonEvidence>().ToArray();
        Assert.Equal("UnsafeLoader", Assert.Single(evidence, e => e.RuleId == "python-unsafe-yaml-deserialization").Captures!["loader"].Text);
        Assert.Single(evidence, e => e.RuleId == "python-deserialization-restriction");
        Assert.Single(evidence, e => e.Capability == "xml_parsing");
        Assert.Equal(3, report.SecurityPaths!.Length);

        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var value = ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "deserialization"));
        var full = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive", Capability: "deserialization"));
        Assert.Equal(1, (int)value["matching_count"]!);
        Assert.Equal(2, (int)full["matching_count"]!);
        Assert.Single(full["entries"]!.AsArray(), row => (string?)row!["rule_id"] == PythonDocument.UnspecifiedYaml);
    }
}
