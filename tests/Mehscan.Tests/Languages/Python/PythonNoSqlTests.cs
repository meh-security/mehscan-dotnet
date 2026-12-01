using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonNoSqlTests
{
    [Fact]
    public void DistinguishesMutableQueryStructureFromTypedValueOperands()
    {
        using var source = new TestRepository();
        source.Write("app.py", """
            from flask import request
            from pymongo import MongoClient
            from boto3 import resource
            from boto3.dynamodb.conditions import Key

            documents = MongoClient()["store"]["documents"]
            table = resource("dynamodb").Table("store")

            def reads(lookalike):
                data = request.get_json()
                documents.find(filter=data)
                documents.find({"group": str(data["group"])})
                documents.find({"group": data["group"]})
                filters = {"group": "public"}
                mirror = filters
                mirror["group"] = data
                documents.find(filters)
                table.query(KeyConditionExpression=Key("name").eq(data["group"]))
                table.query(FilterExpression=data)
                lookalike.find(data)
            """);
        var report = source.Evidence();
        var evidence = report.Evidence.OfType<PythonEvidence>().Where(row => row.Capability == "database_query").ToArray();
        Assert.Equal(6, evidence.Length);
        Assert.Equal(2, evidence.Count(row => row.Tags.Contains("query-role:structured-filter")));
        Assert.Contains(evidence, row => row.Captures!["nosql_query"].Text == "filters" &&
            row.Tags.Contains(PythonDocument.NoSqlResearch));
        Assert.Contains(evidence, row => row.Captures?.GetValueOrDefault("nosql_expression")?.Text == "data[\"group\"]");
        Assert.Equal(3, report.SecurityPaths!.Length);
        Assert.All(report.SecurityPaths!, path => Assert.Equal(["CWE-943"], path.CweCandidates));
    }
}
