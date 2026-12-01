using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonLocalFlowTests
{
    [Fact]
    public void JoinsReachingAssignmentsAndHonorsOverwritesAndEarlyReturn()
    {
        using var source = new TestRepository();
        source.Write("views.py", """
            from django.http import HttpRequest
            from subprocess import run
            from re import sub

            def compose(request: HttpRequest, flag, second):
                domain = request.GET["host"]
                domain = sub(r"^www[.]", "", domain)
                if flag:
                    command = "first {}".format(domain)
                elif second:
                    command = "second {}".format(domain)
                else:
                    command = "fixed"
                return run(command, shell=True)

            def fallback(request: HttpRequest, flag):
                value = request.GET["fallthrough"]
                if flag:
                    value = "fixed"
                return run(value, shell=True)

            def overwritten(request: HttpRequest, flag):
                value = request.GET["overwritten"]
                if flag:
                    value = "fixed"
                else:
                    value = "also fixed"
                return run(value, shell=True)

            def exits(request: HttpRequest, flag):
                value = "fixed"
                if flag:
                    value = request.GET["early_return"]
                    return None
                return run(value, shell=True)

            def loop(request: HttpRequest, items):
                value = "fixed"
                for item in items:
                    value = request.GET["loop"]
                return run(value, shell=True)
            """);
        var report = source.Evidence();
        var evidence = report.Evidence.OfType<PythonEvidence>().ToDictionary(row => row.Id);
        var paths = report.SecurityPaths!.Where(path => path.Capability == "process_execution").ToArray();
        Assert.Equal(["compose", "fallback"], paths.Select(path => evidence[path.SinkEvidenceId].EnclosingSymbol).Order());
        Assert.All(paths, path => Assert.Equal("propagated", path.State));
    }
}
