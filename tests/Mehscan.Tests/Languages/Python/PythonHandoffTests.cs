using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonHandoffTests
{
    [Fact]
    public void TracesWorkerAndRegularCallsToOneCrossFileOperationGroup()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        source.Write("service/api.py", """
            from asyncio import to_thread as run_worker
            from fastapi import Request
            from .transport import load as read

            async def handler(request: Request):
                endpoint = request.query_params["endpoint"]
                await run_worker(read, path=endpoint)
                read(path=endpoint)
            """);
        source.Write("service/transport/__init__.py", "from .client import load\n");
        source.Write("service/transport/client.py", """
            import requests

            def send(path):
                return requests.get(path)

            def load(*, path):
                return send(path)
            """);

        var list = source.Write("scope.txt", "service/api.py\nservice/transport/client.py\n");
        var scope = ChangeRequest.Read(source.Repository, null, list, null, false, "files", "full");
        var report = source.Evidence(scope);
        Assert.Equal(2, report.Coverage.Length);
        Assert.Equal(2, report.SecurityPaths!.Length);
        var paths = report.SecurityPaths!;
        Assert.Single(paths.Select(p => p.SourceEvidenceId).Distinct());
        Assert.Single(paths.Select(p => p.SinkEvidenceId).Distinct());
        Assert.All(paths, path => Assert.Equal("propagated", path.State));
        Assert.Single(paths, path => path.Steps.Any(step => step.Symbol == "asyncio.to_thread argument path"));
        Assert.All(paths, path => Assert.Contains(path.Steps, step => step.Symbol == "call argument path" && step.Location.Path.EndsWith("client.py")));

        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, scope, null, null, out _);
        var groups = ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "outbound_network_request", Grouping: "implementation"));
        Assert.Equal(2, (int)groups["matching_review_count"]!);
        Assert.Equal(1, (int)groups["implementation_count"]!);

        var sourceOnly = source.Write("only.txt", "service/api.py\n");
        var narrow = ChangeRequest.Read(source.Repository, null, sourceOnly, null, false, "files", "full");
        Assert.Empty(source.Evidence(narrow).SecurityPaths!);
    }

    [Fact]
    public void RequiresAStableHelperAndAnExplicitWorkerHandoff()
    {
        using var source = new TestRepository();
        source.Write("service/api.py", """
            from asyncio import to_thread
            from fastapi import Request
            from .client import fetch

            async def handler(request: Request, other):
                payload = request.query_params["path"]
                to_thread(fetch, payload)
                await to_thread(other, payload)
                await to_thread(fetch, **other)
                await to_thread(fetch, payload, missing=other)

            def shadow(request: Request, fetch):
                fetch(request.query_params["path"])
            """);
        source.Write("service/client.py", """
            import requests

            def fetch(path):
                return requests.get(path)
            """);
        Assert.Empty(source.Evidence().SecurityPaths!);
    }
    [Fact]
    public void KeepsBothEndpointsWhenOnlyTheAwaitedSqlCallChanges()
    {
        using var source = new TestRepository();
        source.Write("service/api.py", """
            from fastapi import Request
            from .sql import load

            async def handler(request: Request):
                value = request.query_params["title"]
                await load(value)
            """);
        source.Write("service/sql.py", """
            from sqlalchemy import text

            async def load(phrase, /):
                return text(f"SELECT title FROM books WHERE title = {phrase}")
            """);

        var snapshot = ChangedSnapshot.Bind(source.Root, [new ChangedFile("service/api.py", "modified", ChangedLines: [new(6, 6)])], null);
        var report = source.Evidence(new ChangeRequest(snapshot, "full"));
        var path = Assert.Single(report.SecurityPaths!);
        Assert.Equal("propagated", path.State);
        Assert.Equal(["service/api.py", "service/sql.py"], report.Evidence.OfType<PythonEvidence>().Select(e => e.Location.Path));
        Assert.Contains(path.Steps, step => step.Location.Path == "service/api.py" && step.Symbol == "call argument phrase");
    }
}
