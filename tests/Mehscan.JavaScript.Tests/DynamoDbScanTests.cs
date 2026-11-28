using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class DynamoDbScanTests
{
    [Fact]
    public void FixedQueryWithBoundValuesKeepsCommandAndDispatchAsContext()
    {
        using var repo = new TestRepository();
        repo.Write("catalog.ts", """
            import { DynamoDBClient, QueryCommand as Lookup } from '@aws-sdk/client-dynamodb';
            const catalog = new DynamoDBClient({});
            export function readCatalog(req: { query: { section: string } }) {
              const command = new Lookup({
                TableName: 'Catalog',
                KeyConditionExpression: 'Section = :name',
                ExpressionAttributeValues: { ':name': { S: req.query.section } }
              });
              const pending = command;
              return catalog.send(pending);
            }
            """);

        var report = repo.Evidence();
        var evidence = report.Evidence.OfType<JavaScriptEvidence>();
        var command = Assert.Single(evidence, e => e.RuleId == "typescript-extended-nosql-command");
        var dispatch = Assert.Single(evidence, e => e.RuleId == "typescript-extended-nosql-dispatch");
        Assert.Equal("resource", command.Kind);
        Assert.Equal("@aws-sdk/client-dynamodb.QueryCommand", command.SymbolResolution!.Canonical);
        Assert.Equal("@aws-sdk/client-dynamodb.DynamoDBClient.send", dispatch.SymbolResolution!.Canonical);
        Assert.Equal(command.Id, Assert.Single(dispatch.RelatedEvidence!));
        Assert.Equal("'Section = :name'", dispatch.Captures!["nosql_query"].Text);
        Assert.Contains(JavaScriptDocument.FixedDynamoExpressionTag, dispatch.Tags);
        Assert.DoesNotContain(report.SecurityPaths ?? [], flow => flow.SinkEvidenceId == dispatch.Id);
        Assert.Equal(0, (int?)repo.Reviews()["total_reviews"]);
    }

    [Theory]
    [InlineData("QueryCommand", "KeyConditionExpression")]
    [InlineData("ScanCommand", "FilterExpression")]
    [InlineData("ExecuteStatementCommand", "Statement")]
    public void DocumentClientUsesTheExactQueryExpression(string command, string operand)
    {
        using var repo = new TestRepository();
        repo.Write("catalog.ts", $$"""
            import { DynamoDBClient as Client } from '@aws-sdk/client-dynamodb';
            import * as Models from '@aws-sdk/lib-dynamodb';
            const catalog = Models.DynamoDBDocumentClient.from(new Client({}));
            export function readCatalog(req: any) {
              if (req.query.selection !== 'Catalog') return [];
              const {{operand}} = req.query.selection;
              return catalog.send(new Models.{{command}}({ {{operand}} }));
            }
            """);

        var report = repo.Evidence();
        var dispatch = Assert.Single(report.Evidence.OfType<JavaScriptEvidence>(), e => e.RuleId == "typescript-extended-nosql-dispatch");
        Assert.Equal(operand, dispatch.Captures!["nosql_query"].Text);
        Assert.Equal("@aws-sdk/lib-dynamodb.DynamoDBDocumentClient.send", dispatch.SymbolResolution!.Canonical);
        Assert.Contains("nosql-structure:expression-syntax", dispatch.Tags);
        var flow = Assert.Single(report.SecurityPaths!, path => path.SinkEvidenceId == dispatch.Id);
        Assert.Equal(["CWE-943"], flow.CweCandidates);
    }

    [Theory]
    [InlineData("const client = { send() {} }; client.send(new QueryCommand({ TableName: 'Catalog' }));")]
    [InlineData("const client = new DynamoDBClient({}); function read(QueryCommand: any) { client.send(new QueryCommand({})); }")]
    [InlineData("const client = new DynamoDBClient({}); const alias = client; alias.send = () => {}; client.send(new QueryCommand({}));")]
    [InlineData("let client = new DynamoDBClient({}); client = fallback(); client.send(new QueryCommand({}));")]
    [InlineData("const client = new DynamoDBClient({}); if (false) client.send(new QueryCommand({}));")]
    [InlineData("const unused = new QueryCommand({ TableName: 'Catalog' });")]
    public void IgnoresLookalikesReplacedReceiversAndUnusedCommands(string statement)
    {
        using var repo = new TestRepository();
        repo.Write("catalog.ts", $$"""
            import { DynamoDBClient, QueryCommand } from '@aws-sdk/client-dynamodb';
            {{statement}}
            """);

        Assert.DoesNotContain(repo.Evidence().Evidence.OfType<JavaScriptEvidence>(),
            e => e.RuleId is "typescript-extended-nosql-command" or "typescript-extended-nosql-dispatch");
    }

    [Theory]
    [InlineData("options.KeyConditionExpression = updated;")]
    [InlineData("inspect(command);")]
    public void MutatedOrEscapedCommandsKeepTheBoundaryWithoutTransferringStaleOperands(string use)
    {
        using var repo = new TestRepository();
        repo.Write("catalog.ts", $$"""
            import { DynamoDBClient, QueryCommand } from '@aws-sdk/client-dynamodb';
            const client = new DynamoDBClient({});
            export function readCatalog(updated: string) {
              const options = { KeyConditionExpression: 'Section = :name' };
              const command = new QueryCommand(options);
              {{use}}
              return client.send(command);
            }
            """);
        var dispatch = Assert.Single(repo.Evidence().Evidence.OfType<JavaScriptEvidence>(),
            e => e.RuleId == "typescript-extended-nosql-dispatch");
        Assert.Contains("dynamodb-query:unresolved-input", dispatch.Tags);
        Assert.DoesNotContain("nosql_query", dispatch.Captures!.Keys);
        Assert.Equal(0, (int?)repo.Reviews()["total_reviews"]);
    }
}
