using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class ScriptReviewIdentityTests
{
    [Theory]
    [InlineData("js")]
    [InlineData("ts")]
    [InlineData("tsx")]
    public void DirectArgumentIdentitySurvivesOtherUsesButDuplicateCallsStayAmbiguous(string extension)
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        const string firstCall = """res.cookie("token", reference, options);""";
        const string secondCall = """res.cookie("session", reference, options);""";
        const string code = $$"""
            export function example(res, options) {
                const reference = "fixture";
                record(reference);
                {{firstCall}}
                {{secondCall}}
            }
            """;
        string path = "example." + extension;
        source.Write(path, code);
        var baseline = Subjects("baseline");
        Assert.Equal(2, baseline.Length);
        Assert.All(baseline, subject =>
        {
            Assert.Equal("structural", (string?)subject["continuity"]);
            Assert.Null(subject["relationship_scope"]!["source_snapshot"]);
        });
        Assert.Equal(2, baseline.Select(s => Key(s["relationship_scope"]!["source"]!)).Distinct().Count());

        string edited = code.Replace("record(reference);", "record(reference);\n    recordAgain(reference);", StringComparison.Ordinal)
            .Replace("reference, options", "/* recorded use */ reference, options", StringComparison.Ordinal);
        source.Write(path, edited);
        var revised = Subjects("edited");
        Assert.All(revised, subject => Assert.Equal("structural", (string?)subject["continuity"]));
        Assert.Equal(baseline.Select(s => (string?)s["subject_key"]).Order(StringComparer.Ordinal),
            revised.Select(s => (string?)s["subject_key"]).Order(StringComparer.Ordinal));

        source.Write(path, code.Replace(firstCall, firstCall + "\n    " + firstCall, StringComparison.Ordinal));
        var duplicate = Subjects("duplicate");
        Assert.Equal(2, duplicate.Count(s => (string?)s["continuity"] == "ambiguous"));
        var unique = Assert.Single(duplicate, s => (string?)s["continuity"] == "structural");
        Assert.Contains(baseline, s => (string?)s["subject_key"] == (string?)unique["subject_key"]);

        JsonNode[] Subjects(string stage)
        {
            string output = Path.Combine(artifacts.Root, stage);
            ReviewBundles.CreateInventory(source.Root, output, false, null, "fixture/argument-identity", null, out _);
            var subjects = JsonNode.Parse(File.ReadAllText(Path.Combine(output, "scan-cache.json")))!
                ["identity_catalog"]!["subjects"]!.AsObject().Where(row =>
                    ((string?)row.Value!["occurrence"]!["weakness_identity"])?.EndsWith("-auth-cookie-missing-secure",
                        StringComparison.Ordinal) == true && (string?)row.Value["relationship_scope"]!["kind"] == "source_to_operation").ToArray();
            if (stage == "baseline")
                ReviewBundles.BuildRun(source.Root, Path.Combine(artifacts.Root, "bundles"), 6, false, 128_000, 5, null,
                    new(Inventory: output, ReviewIds: subjects.Select(row => row.Key).ToArray()), null);
            return subjects.Select(row => row.Value!).ToArray();
        }

        static string Key(JsonNode operation) => operation["structural_context"]!.ToJsonString();
    }
}
