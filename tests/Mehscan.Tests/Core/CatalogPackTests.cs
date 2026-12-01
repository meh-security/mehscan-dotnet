using System.IO.Compression;
using System.Text.Json;
using Mehscan.CatalogBuild;
using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class CatalogPackTests
{
    private const string Rule = """
        - id: sample-sql
          language: javascript
          kind: sink
          capability: database_query
          version: 1
          title: Query
          ai: { investigate: [binding] }
          provenance: { note: fixture }
          match:
            any:
              - calls:
                  receiver: $DB
                  methods: [raw, fromRaw]
                  arguments: ['($Q)', '($Q, $$$REST)']
                captures: { query: Q }
        """;
    private const string Questions = """{"definitions":{"boundary":"Which boundary?"},"controls":{"Read":{"ref":"boundary"},"Write":{"ref":"boundary"}}}""";

    private static void Build(TestRepository repo, string name)
    {
        CatalogCompiler.WritePack(repo.Root, Path.Combine(repo.Root, "questions.json"), Path.Combine(repo.Root, name));
    }

    private static TestRepository Fixture()
    {
        var repo = new TestRepository();
        repo.Write("legacy-rule-order.txt", "sample-sql\n");
        repo.Write("code/sql.yml", Rule);
        repo.Write("relations/security-paths.yml", "[]");
        repo.Write("questions.json", Questions);
        return repo;
    }

    [Fact]
    public void PackIsReproducibleAndNewMethodAddsOnlyItsTwoOrderedAlternatives()
    {
        using var repo = Fixture();
        Build(repo, "first.zip");
        Build(repo, "second.zip");
        Assert.Equal(File.ReadAllBytes(Path.Combine(repo.Root, "first.zip")), File.ReadAllBytes(Path.Combine(repo.Root, "second.zip")));

        repo.Write("code/sql.yml", Rule.Replace("raw, fromRaw", "raw, fromRaw, added", StringComparison.Ordinal));
        Build(repo, "second.zip");
        using var zip = ZipFile.OpenRead(Path.Combine(repo.Root, "second.zip"));
        using var rows = Read(zip, "rules/javascript.json");
        var patterns = rows.RootElement[0].GetProperty("match").GetProperty("any").EnumerateArray().ToArray();
        Assert.Equal(["$DB.raw($Q)", "$DB.raw($Q, $$$REST)", "$DB.fromRaw($Q)", "$DB.fromRaw($Q, $$$REST)",
            "$DB.added($Q)", "$DB.added($Q, $$$REST)"], patterns.Select(p => p.GetProperty("pattern").GetString()));
        Assert.All(patterns, p => Assert.Equal("Q", p.GetProperty("captures").GetProperty("query").GetString()));
        using var questions = Read(zip, "questions.json");
        var controls = questions.RootElement.GetProperty("controls");
        Assert.False(questions.RootElement.TryGetProperty("definitions", out _));
        Assert.Equal("Which boundary?", controls.GetProperty("Read").GetString());
        Assert.Equal("Which boundary?", controls.GetProperty("Write").GetString());
    }

    private const string Relations = """
        source_sets: { request: [http, rpc] }
        default_strategy: bounded
        relations:
        - id: query-path
          source: { set: request }
          sink: { capability: database_query, input_roles: [query] }
        - id: file-path
          source: { capability: upload }
          sink: { capability: write, input_roles: [path] }
          strategy: stored
        """;

    [Fact]
    public void VariantSharesOrderedContextPatternsButKeepsItsOwnIdentityAndGuide()
    {
        using var repo = Fixture();
        var rule = Rule[..Rule.IndexOf("      - calls:", StringComparison.Ordinal)] + """
                  - patterns: ['$DB.raw($Q)', '$DB.query($Q)']
                    context: 'wrap({pattern})'
                    selector: call_expression
                    captures: { query: Q }
              variants:
                - id: typed-sql
                  language: typescript
                  title: Typed query
                  tags: [typed]
            """;
        repo.Write("code/sql.yml", rule);
        Build(repo, "test.zip");
        using var zip = ZipFile.OpenRead(Path.Combine(repo.Root, "test.zip"));
        using var js = Read(zip, "rules/javascript.json");
        using var ts = Read(zip, "rules/typescript.json");
        using var guidance = Read(zip, "guidance.json");
        var original = js.RootElement[0];
        var variant = ts.RootElement[0];
        Assert.False(original.TryGetProperty("tags", out _));
        Assert.Equal("typed", variant.GetProperty("tags")[0].GetString());
        Assert.Equal("typed-sql", variant.GetProperty("id").GetString());
        Assert.Equal("Query", guidance.RootElement.GetProperty("sample-sql").GetProperty("title").GetString());
        Assert.Equal("Typed query", guidance.RootElement.GetProperty("typed-sql").GetProperty("title").GetString());
        Assert.Equal(original.GetProperty("match").GetRawText(), variant.GetProperty("match").GetRawText());
        var rows = variant.GetProperty("match").GetProperty("any").EnumerateArray().ToArray();
        Assert.Equal(["wrap($DB.raw($Q))", "wrap($DB.query($Q))"], rows.Select(r => r.GetProperty("context").GetString()));
        Assert.All(rows, row => Assert.Equal("call_expression", row.GetProperty("selector").GetString()));
    }

    [Fact]
    public void NamedSourcesAndDefaultStrategyExpandWithoutChangingOverrides()
    {
        using var repo = Fixture();
        repo.Write("relations/security-paths.yml", Relations);
        Build(repo, "test.zip");
        using var zip = ZipFile.OpenRead(Path.Combine(repo.Root, "test.zip"));
        using var relations = Read(zip, "relations.json");
        var first = relations.RootElement[0];
        Assert.Equal(["http", "rpc"], first.GetProperty("source").GetProperty("capabilities").EnumerateArray().Select(v => v.GetString()));
        Assert.Equal("bounded", first.GetProperty("strategy").GetString());
        var second = relations.RootElement[1];
        Assert.Equal("upload", second.GetProperty("source").GetProperty("capability").GetString());
        Assert.Equal("stored", second.GetProperty("strategy").GetString());
    }

    [Theory]
    [InlineData("set: request", "set: unknown", "unknown source set")]
    [InlineData("set: request", "set: request, capability: http", "expected one source")]
    [InlineData("default_strategy: bounded", "", "missing strategy")]
    public void InvalidRelationshipIdentifiesSourceAndRelationship(string oldValue, string newValue, string error)
    {
        using var repo = Fixture();
        repo.Write("relations/security-paths.yml", Relations.Replace(oldValue, newValue));
        var failure = Assert.Throws<InvalidDataException>(() => Build(repo, "test.zip"));
        Assert.Contains("security-paths.yml: query-path", failure.Message);
        Assert.Contains(error, failure.Message);
    }

    [Theory]
    [InlineData("  variants: []", "nonempty variants")]
    [InlineData("  variants: [{id: other, language: javascript}]", "duplicate variant language")]
    [InlineData("  variants: [{id: other, language: typescript, capability: other}]", "unsupported variant field")]
    [InlineData("      - patterns: []", "nonempty list")]
    [InlineData("      - {patterns: [a], selector: call, context: wrap}", "exactly one {pattern}")]
    [InlineData("      - {patterns: [a], selector: call, context: '{pattern}{pattern}'}", "exactly one {pattern}")]
    public void InvalidAuthoringFormsIdentifySourceAndRule(string addition, string error)
    {
        using var repo = Fixture();
        repo.Write("code/sql.yml", Rule + "\n" + addition);
        var failure = Assert.Throws<InvalidDataException>(() => Build(repo, "test.zip"));
        Assert.Contains("code/sql.yml: sample-sql", failure.Message);
        Assert.Contains(error, failure.Message);
    }

    [Fact]
    public void ExplainResolvesAnExpandedRuleAndItsRoleSpecificRelationships()
    {
        var info = RuleCatalog.Explain("javascript-extended-sql-query");
        Assert.Equal("JavaScriptAnalysis", (string?)info["registered_language_pass"]);
        Assert.True(info["rule"]!["match"]!["any"]!.AsArray().Count > 1);
        Assert.NotNull(info["guidance"]!["provenance"]);
        Assert.Contains(info["relations_by_capability"]!.AsArray(), r =>
            (string?)r!["id"] == "cwe-89-remote-request-to-database-query" && (string?)r["role"] == "sink");
        var relation = RuleCatalog.Explain("cwe-89-remote-request-to-database-query")["relation"];
        Assert.Equal("query", (string?)relation!["protection"]!["relation_role"]);
        var php = RuleCatalog.Explain("php-http-request-data");
        Assert.Equal("PhpScanner", (string?)php["registered_language_pass"]);
        Assert.Contains(php["relations_by_capability"]!.AsArray(), r =>
            (string?)r!["id"] == "cwe-915-php-request-to-model-attributes" && (string?)r["role"] == "source");
        Assert.Equal("assigned_fields", (string?)RuleCatalog.Explain("cwe-915-php-request-to-model-attributes")
            ["relation"]!["sink"]!["input_roles"]![0]);
        Assert.Equal("KotlinScanner", (string?)RuleCatalog.Explain("kotlin-exposed-sql-exec")["registered_language_pass"]);
        Assert.Throws<ArgumentException>(() => RuleCatalog.Explain("missing-rule-or-relationship"));
    }

    [Fact]
    public void SourceMoveChangesProvenanceAndPreservesRevisionAndOrder()
    {
        using var repo = Fixture();
        repo.Write("code/a.yml", Rule.Replace("sample-sql", "additional-sql"));
        Build(repo, "before.zip");
        File.Move(Path.Combine(repo.Root, "code/sql.yml"), Path.Combine(repo.Root, "code/other.yml"));
        Build(repo, "after.zip");
        using var first = ZipFile.OpenRead(Path.Combine(repo.Root, "before.zip"));
        using var second = ZipFile.OpenRead(Path.Combine(repo.Root, "after.zip"));
        using var before = Read(first, "manifest.json");
        using var after = Read(second, "manifest.json");
        Assert.Equal(before.RootElement.GetProperty("revision").GetString(), after.RootElement.GetProperty("revision").GetString());
        var entries = after.RootElement.GetProperty("rules");
        Assert.Equal("sample-sql", entries[0].GetProperty("id").GetString());
        Assert.Equal("code/other.yml", entries[0].GetProperty("source").GetString());
        Assert.Equal("additional-sql", entries[1].GetProperty("id").GetString());
    }

    [Theory]
    [InlineData("duplicate", "duplicate rule ID")]
    [InlineData("capture", "undefined capture")]
    [InlineData("conflict", "ambiguous calls")]
    [InlineData("reference", "invalid question reference")]
    public void InvalidSourcePreservesPreviousPack(string error, string diagnostic)
    {
        using var repo = Fixture();
        Build(repo, "catalog.zip");
        string output = Path.Combine(repo.Root, "catalog.zip");
        var original = File.ReadAllBytes(output);
        switch (error)
        {
            case "duplicate": repo.Write("code/duplicate.yml", Rule); break;
            case "capture": repo.Write("code/sql.yml", Rule.Replace("query: Q", "query: LOST")); break;
            case "conflict": repo.Write("code/sql.yml", Rule.Replace("receiver: $DB", "extra: value\n          receiver: $DB")); break;
            case "reference": repo.Write("questions.json", Questions.Replace("\"ref\":\"boundary\"", "\"ref\":\"unknown\"")); break;
        }
        var failure = Assert.Throws<InvalidDataException>(() => Build(repo, "catalog.zip"));
        Assert.Contains(diagnostic, failure.Message);
        Assert.Equal(original, File.ReadAllBytes(output));
    }

    [Fact]
    public void LdapEdgesKeepSeparateOperandsControlsAndProvenance()
    {
        var rows = CatalogPack.Bundled.Read("relations.json").EnumerateArray()
            .Where(row => row.GetProperty("sink").GetProperty("capability").GetString() == "ldap_query").ToArray();
        Assert.Contains(rows, r => Matches(r, "filter", "ldap_filter_encoding"));
        Assert.Contains(rows, r => Matches(r, "distinguished_name", "ldap_distinguished_name_encoding"));

        static bool Matches(JsonElement row, string role, string control) =>
            row.GetProperty("sink").GetProperty("input_roles")[0].GetString() == role &&
            row.GetProperty("protection").GetProperty("capability").GetString() == control &&
            row.GetProperty("protection").GetProperty("relation_role").GetString() == role &&
            row.GetProperty("strategy").GetString() == "bounded_local_value";
    }

    [Theory]
    [InlineData(true, "Unsupported rule catalog version")]
    [InlineData(false, "checksum mismatch")]
    public void ReaderRejectsIncompatibleOrCorruptPack(bool futureVersion, string diagnostic)
    {
        using var repo = Fixture();
        Build(repo, "catalog.zip");
        string path = Path.Combine(repo.Root, "catalog.zip");
        using (var zip = ZipFile.Open(path, ZipArchiveMode.Update))
        {
            string entry = futureVersion ? "manifest.json" : "questions.json";
            zip.GetEntry(entry)!.Delete();
            using var writer = new StreamWriter(zip.CreateEntry(entry).Open());
            writer.Write(futureVersion ? """{"version":999}""" : "{}");
        }
        var pack = new CatalogPack(() => File.OpenRead(path));
        var failure = Assert.Throws<InvalidDataException>(() => pack.Read("questions.json"));
        Assert.Contains(diagnostic, failure.Message);
    }

    private static JsonDocument Read(ZipArchive archive, string name)
    {
        using var stream = archive.GetEntry(name)!.Open();
        return JsonDocument.Parse(stream);
    }
}
