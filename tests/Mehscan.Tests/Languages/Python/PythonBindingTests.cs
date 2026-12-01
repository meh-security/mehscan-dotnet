using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonBindingTests
{
    [Fact]
    public void ResolvesImportsAndRejectsNamesShadowedInTheSameScope()
    {
        using var source = new TestRepository();
        source.Write("app.py", """
            import subprocess as process
            from pickle import loads as deserialize

            def owned(text, payload):
                process.run(args=text, shell=True)
                deserialize(payload)

            def ambiguous(process, payload):
                process.run(payload)

            def replaced(payload):
                import pickle as codec
                codec = payload
                codec.loads(payload)
            """);
        var results = source.Evidence().Evidence.OfType<PythonEvidence>().ToArray();
        Assert.Equal(2, results.Length);
        var launch = Assert.Single(results, e => e.RuleId == "python-process-execution");
        Assert.Equal("subprocess.run", launch.SymbolResolution!.Canonical);
        Assert.Equal("text", launch.Captures!["command"].Text);
        Assert.Contains("shell-command-text", launch.Tags);
        var mode = Assert.Single(launch.Context.OperandFacts!);
        Assert.Equal("process_shell_mode", mode.Kind);
        Assert.Equal("true", mode.Value);
        Assert.Equal("payload", Assert.Single(results, e => e.RuleId == "python-pickle-deserialization").Captures!["payload"].Text);
    }

    [Fact]
    public void LinksOnlyBoundRequestReadsToTheActualOperationOperand()
    {
        using var source = new TestRepository();
        source.Write("app.py", """
            import requests
            from flask import request as incoming
            from django.http import HttpRequest

            def from_flask():
                requests.get(incoming.headers["Destination"])

            def from_django(incoming: HttpRequest):
                requests.get(incoming.GET.get("destination"))

            def opaque(incoming):
                requests.get(incoming.headers["Destination"])
            """);
        var report = source.Evidence(workers: 4);
        var ingress = report.Evidence.OfType<PythonEvidence>().Where(e => e.RuleId == "python-http-request-data")
            .ToDictionary(e => e.Id, e => e.EnclosingSymbol);
        Assert.Equal(2, ingress.Count);
        Assert.Equal(["from_django", "from_flask"], report.SecurityPaths!.Select(path => ingress[path.SourceEvidenceId]).Order());
        Assert.All(report.SecurityPaths!, path => Assert.Equal("direct", path.State));
    }

    [Fact]
    public void RequiresTheExactArtifactOptionAndChecksRepositoryModuleOwnership()
    {
        using var source = new TestRepository();
        source.Write("requests.py", "def get(url): return url\n");
        source.Write("app.py", """
            import requests
            from numpy import load as array_load
            from torch import load as model_load

            requests.get(data)
            array_load(allow_pickle=True, file=artifact)
            array_load(other, allow_pickle=False)
            array_load(other, allow_pickle=True, **options)
            model_load(other, weights_only=False)
            model_load(other, weights_only=True)
            """);
        var results = source.Evidence().Evidence.OfType<PythonEvidence>().ToArray();
        Assert.Equal(["python-numpy-pickle-artifact-deserialization", "python-torch-pickle-artifact-deserialization"],
            results.Select(e => e.RuleId));
        Assert.Equal("artifact", results[0].Captures!["payload"].Text);
        Assert.Equal("other", results[1].Captures!["payload"].Text);
    }
}
