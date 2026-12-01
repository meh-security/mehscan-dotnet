using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonOpenApiTests
{
    [Fact]
    public void UsesDeclaredOperationArgumentsAndKeepsTheSpecInScope()
    {
        using var repository = new TestRepository();
        repository.Write("openapi.yml", """
            openapi: 3.0.3
            servers:
              - url: /v1
            paths:
              /preview:
                post:
                  operationId: svc.api.preview
                  requestBody:
                    content:
                      application/json:
                        schema:
                          x-body-name: fields
                          type: object
              /missing:
                get:
                  operationId: external.api.preview
            """);
        repository.Write("svc/api.py", """
            import connexion
            from jinja2 import Template as Page
            from .files import read

            def preview(fields, internal=None):
                name = fields.get("file")
                read(name)
                page = Page("Preview " + fields.get("markup"))
                return page.render()
            """);
        repository.Write("svc/files.py", """
            def read(name):
                return open(name)
            """);

        var list = repository.Write("scope.txt", "svc/api.py\nsvc/files.py\n");
        var scope = ChangeRequest.Read(repository.Repository, null, list, null, false, "files", "full");
        var report = repository.Evidence(scope);
        var evidence = report.Evidence.OfType<PythonEvidence>().ToArray();
        var handler = Assert.Single(evidence, row => row.RuleId == "python-connexion-openapi-handler-entrypoint");
        Assert.Equal("/v1/preview", Assert.Single(handler.Context.HttpRoutes!).Path);
        Assert.Contains(handler.Context.OperandFacts!, fact => fact.Location.Path == "openapi.yml");
        var parameter = Assert.Single(evidence, row => row.RuleId == "python-openapi-operation-parameter");
        Assert.Equal("fields", parameter.Captures!["name"].Text);
        Assert.Equal(["filesystem_read", "template_evaluation"], report.SecurityPaths!.Select(path => path.Capability).Order());
        Assert.All(report.SecurityPaths!, path => Assert.Equal(parameter.Id, path.SourceEvidenceId));
    }
}
