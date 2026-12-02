using System.IO.Compression;
using System.Text.Json;
using System.Text.Json.Nodes;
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
    private const string TypedRule = """
        - id: new-jdbc-detector
          language: kotlin
          kind: sink
          capability: database_query
          version: 1
          title: Query
          ai: {}
          provenance: { note: fixture }
          match:
            typed_call:
              receiver: java.sql.Statement
              methods:
                executeQuery: [1]
                executeLargeUpdate: [1, 2]
              captures:
                query: { argument: 0, reject_known_non_string: true }
        """;

    private static void Build(TestRepository repo, string name)
    {
        CatalogCompiler.WritePack(repo.Root, Path.Combine(repo.Root, "questions.json"), Path.Combine(repo.Root, name));
    }

    private static TestRepository Fixture()
    {
        var repo = new TestRepository();
        repo.Write("legacy-rule-order.txt", "sample-sql\n");
        repo.Write("legacy-relation-order.txt", "query-path\nfile-path\n");
        repo.Write("code/sql.yml", Rule);
        repo.Write("queries/relations.yml", "[]");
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
    public void TypedCallCompilesOrderedMethodsAndCapturesFromOneRule()
    {
        using var repo = Fixture();
        repo.Write("database/kotlin.yml", TypedRule);
        Build(repo, "catalog.zip");
        using var zip = ZipFile.OpenRead(Path.Combine(repo.Root, "catalog.zip"));
        using var shard = Read(zip, "rules/kotlin.json");
        var rule = Assert.Single(shard.RootElement.EnumerateArray());
        var match = rule.GetProperty("match");
        Assert.Equal("new-jdbc-detector", rule.GetProperty("id").GetString());
        Assert.Equal("java.sql.Statement", match.GetProperty("typed_call").GetProperty("receiver").GetString());
        var patterns = match.GetProperty("any").EnumerateArray().ToArray();
        Assert.Equal(["$RECEIVER.executeQuery($ARG0)", "$RECEIVER.executeLargeUpdate($ARG0)",
            "$RECEIVER.executeLargeUpdate($ARG0, $ARG1)"], patterns.Select(p => p.GetProperty("pattern").GetString()));
        Assert.All(patterns, p => Assert.Equal("ARG0", p.GetProperty("captures").GetProperty("query").GetString()));
    }

    [Fact]
    public void TypedCallKeepsTrailingLambdasSeparateFromPositionalArguments()
    {
        using var repo = Fixture();
        repo.Write("database/kotlin.yml", TypedRule.Replace("receiver: java.sql.Statement",
            "receiver: [example.Client, example.Operations]", StringComparison.Ordinal)
            .Replace("executeLargeUpdate: [1, 2]", "executeLargeUpdate: { arguments: [1], trailing_lambda: [1, 2] }", StringComparison.Ordinal));
        Build(repo, "catalog.zip");
        using var zip = ZipFile.OpenRead(Path.Combine(repo.Root, "catalog.zip"));
        using var shard = Read(zip, "rules/kotlin.json");
        var match = Assert.Single(shard.RootElement.EnumerateArray()).GetProperty("match");
        Assert.Equal(["example.Client", "example.Operations"],
            match.GetProperty("typed_call").GetProperty("receiver").EnumerateArray().Select(r => r.GetString()));
        Assert.Equal(["$RECEIVER.executeQuery($ARG0)", "$RECEIVER.executeLargeUpdate($ARG0)",
            "$RECEIVER.executeLargeUpdate($ARG0) { $$$BODY }", "$RECEIVER.executeLargeUpdate($ARG0, $ARG1) { $$$BODY }"],
            match.GetProperty("any").EnumerateArray().Select(p => p.GetProperty("pattern").GetString()));
    }

    [Theory]
    [InlineData("java.sql.Statement", "Statement", "qualified type")]
    [InlineData("java.sql.Statement", "[java.sql.Statement, java.sql.Statement]", "duplicate typed_call receiver")]
    [InlineData("[1, 2]", "[1, 1]", "duplicate arity")]
    [InlineData("[1, 2]", "{ callbacks: [1] }", "invalid typed_call shapes")]
    [InlineData("[1, 2]", "{ trailing_lambda: [0] }", "outside the arguments")]
    [InlineData("argument: 0", "argument: 1", "outside the arguments")]
    [InlineData("reject_known_non_string: true", "reject_known_non_string: maybe", "expected true or false")]
    [InlineData("language: kotlin", "language: java", "supported by the Kotlin pass")]
    [InlineData("receiver: java.sql.Statement", "receiver: java.sql.Statement\n      after_match: jdbc_prepared_uses", "requires a JDBC preparation sink")]
    public void InvalidTypedCallIdentifiesTheRuleAndField(string oldValue, string newValue, string diagnostic)
    {
        using var repo = Fixture();
        repo.Write("database/kotlin.yml", TypedRule.Replace(oldValue, newValue, StringComparison.Ordinal));
        var failure = Assert.Throws<InvalidDataException>(() => Build(repo, "catalog.zip"));
        Assert.Contains("database/kotlin.yml: new-jdbc-detector", failure.Message);
        Assert.Contains(diagnostic, failure.Message);
    }

    [Fact]
    public void TypedJdbcExplanationShowsTheActualSinkRoleAndPreparedAnalysis()
    {
        var jdbc = RuleCatalog.Explain("kotlin-jdbc-statement-query");
        Assert.Equal("KotlinScanner", (string?)jdbc["detector"]!["consumer"]);
        var relationship = Assert.Single(jdbc["applicable_sink_relationships"]!.AsArray());
        Assert.Equal("cwe-89-remote-request-to-database-query", (string?)relationship!["id"]);
        Assert.Equal("query", (string?)relationship["input_role"]);
        Assert.Equal("KotlinScanner", (string?)relationship["path_consumer"]);
        var prepared = RuleCatalog.Explain("kotlin-jdbc-prepare-query");
        Assert.Equal("jdbc_prepared_uses", (string?)prepared["detector"]!["after_match"]);
    }

    [Theory]
    [InlineData("", "expected nonempty list")]
    [InlineData("  csharp_passes: [Unknown]", "invalid or duplicate C# pattern pass")]
    [InlineData("  csharp_passes: [Database, Database]", "invalid or duplicate C# pattern pass")]
    public void CsharpPatternsRequireKnownDistinctPasses(string owner, string diagnostic)
    {
        using var repo = Fixture();
        repo.Write("code/sql.yml", Rule.Replace("language: javascript", "language: csharp", StringComparison.Ordinal)
            + "\n" + owner);
        var failure = Assert.Throws<InvalidDataException>(() => Build(repo, "catalog.zip"));
        Assert.Contains("code/sql.yml: sample-sql", failure.Message);
        Assert.Contains(diagnostic, failure.Message);
    }

    [Fact]
    public void CsharpCatalogExposesPatternNativeAndCatalogOnlyOwners()
    {
        var catalog = RuleCatalog.List(null, "csharp", null);
        var ids = catalog["rules"]!.AsArray().Select(row => (string?)row!["id"]).ToArray();
        Assert.Equal(ids.Length, ids.Distinct(StringComparer.Ordinal).Count());
        Assert.All(CsharpScanner.RuleIds.Value, id => Assert.Contains(id, ids));

        var outbound = RuleCatalog.Explain("csharp-outbound-http");
        Assert.Equal("rules/network/outbound-request.yml", (string?)outbound["source"]);
        Assert.Equal(["HttpClients", "WebRequests"], outbound["detector"]!["passes"]!.AsArray().Select(pass => (string?)pass!["pass"]));
        Assert.Equal("procedural", (string?)RuleCatalog.Explain("csharp-multipart-section-body")["detector"]!["kind"]);
        Assert.Equal("Mehscan/Languages/Dotnet/CsharpDatabase.cs", (string?)RuleCatalog.Explain("csharp-sql-command-text")["source"]);
        Assert.Equal("catalog_only", (string?)RuleCatalog.Explain("csharp-binary-deserialization")["detector"]!["kind"]);

        var relationship = Assert.Single(catalog["relationships"]!.AsArray());
        var flow = RuleCatalog.Explain((string)relationship!["id"]!);
        Assert.Equal("Mehscan/Languages/Dotnet/CsharpInputPaths.cs", (string?)flow["source"]);
        Assert.Equal("rules/process/relations.yml",
            (string?)RuleCatalog.Explain("cwe-78-remote-request-to-process-execution")["source"]);
    }

    [Fact]
    public void CatalogNamesTheExecutableOwnerAcrossLanguages()
    {
        var metadata = RuleCatalog.Explain("javascript-extended-nosql-request");
        Assert.Equal("catalog_only", (string?)metadata["detector"]!["kind"]);
        var native = RuleCatalog.Explain("javascript-extended-sql-query");
        Assert.Equal("procedural", (string?)native["detector"]!["kind"]);
        Assert.Equal("JavaScriptAnalysis", (string?)native["detector"]!["consumer"]);
        Assert.Equal("definition", (string?)RuleCatalog.Explain("php-http-request-data")["detector"]!["kind"]);
        Assert.Equal("pattern", (string?)RuleCatalog.Explain("go-database-query")["detector"]!["kind"]);
        Assert.Equal("TemplateScanner", (string?)RuleCatalog.Explain(Razor.RuleIds[0])["detector"]!["consumer"]);

        var raw = RuleCatalog.Compile([AstGrep.Language.Javascript])[AstGrep.Language.Javascript];
        Assert.Contains(raw.Items, item => item.Definition.Id == "javascript-extended-sql-query");
        Assert.DoesNotContain(RuleCatalog.CompileEvidence(AstGrep.Language.Javascript).Items,
            item => item.Definition.Id == "javascript-extended-sql-query");
    }

    [Fact]
    public void ObservedRuleCanBeTracedFromEvidenceWithoutASecondDeclaration()
    {
        using var report = JsonDocument.Parse("""
            {
              "coverage": [{"path":"example.go","language":"go"}],
              "evidence": [
                {"rule_id":"fixture-observed-rule","kind":"resource","capability":"resource_access",
                 "location":{"path":"example.go"},"provenance":{"engine":"fixture pass"},"captures":{"value":{}}}
              ]
            }
            """);
        var result = RuleCatalog.Explain("fixture-observed-rule", report.RootElement);
        Assert.Equal("GoScanner", (string?)result["registered_language_pass"]);
        Assert.Equal("Mehscan/Languages/Go/GoScanner.cs", (string?)result["source"]);
        Assert.Equal("fixture pass", (string?)result["detector"]!["engine"]);
        Assert.Equal("value", (string?)result["detector"]!["capture_roles"]![0]);
    }

    [Fact]
    public void CatalogSourcesUseTheirOwningFamilies()
    {
        var pack = CatalogPack.Current;
        foreach (var rule in pack.Members.EnumerateArray())
        {
            string source = rule.GetProperty("source").GetString()!;
            Assert.Contains('/', source);
            Assert.False(source.StartsWith("code/", StringComparison.Ordinal));
        }
        foreach (var relation in pack.Read("relations.json").EnumerateArray())
        {
            string source = pack.RelationSource(relation.GetProperty("id").GetString()!);
            Assert.EndsWith("/relations.yml", source);
            Assert.StartsWith("rules/", source);
        }
    }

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
        repo.Write("queries/relations.yml", Relations);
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
        repo.Write("queries/relations.yml", Relations.Replace(oldValue, newValue));
        var failure = Assert.Throws<InvalidDataException>(() => Build(repo, "test.zip"));
        Assert.Contains("relations.yml: query-path", failure.Message);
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
        var explanation = RuleCatalog.Explain("cwe-89-remote-request-to-database-query");
        Assert.Equal("rules/database/relations.yml", (string?)explanation["source"]);
        var relation = explanation["relation"];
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
    public void ListFiltersByLanguageCweAndProtectionCapability()
    {
        var kotlin = RuleCatalog.List("cwe-89", "Kotlin", null);
        Assert.Contains(kotlin["rules"]!.AsArray(), row => (string?)row!["id"] == "kotlin-exposed-sql-exec"
            && (string?)row["source"] == "rules/database/kotlin-queries.yml");
        Assert.All(kotlin["rules"]!.AsArray(), row => Assert.Equal("kotlin", (string?)row!["language"]));
        Assert.Empty(kotlin["relationships"]!.AsArray());

        var protection = RuleCatalog.List("CWE-89", null, "sql_parameterization");
        Assert.NotEmpty(protection["rules"]!.AsArray());
        Assert.All(protection["rules"]!.AsArray(), row => Assert.Equal("rules/database/parameterization.yml", (string?)row!["source"]));
        var link = Assert.Single(protection["relationships"]!.AsArray());
        Assert.Equal("cwe-89-remote-request-to-database-query", (string?)link!["id"]);
        Assert.Equal("rules/database/relations.yml", (string?)link["source"]);

        var database = RuleCatalog.List(null, null, "database_query");
        Assert.Contains(database["relationships"]!.AsArray(), row =>
            (string?)row!["id"] == "cwe-943-remote-request-to-nosql-query"
            && (string?)row["source"] == "rules/database/relations.yml");
    }

    [Fact]
    public void FilesystemDiscoveryFollowsTheSinkAcrossCweBoundaries()
    {
        var include = RuleCatalog.List("CWE-98", "php", "filesystem_read");
        Assert.Contains(include["rules"]!.AsArray(), row => (string?)row!["id"] == "php-file-inclusion"
            && (string?)row["source"] == "rules/filesystem/php-files.yml");

        var archive = RuleCatalog.Explain("cwe-22-archive-entry-to-filesystem-write");
        Assert.Equal("rules/filesystem/relations.yml", (string?)archive["source"]);
        Assert.Equal("archive_entry_path", (string?)archive["relation"]!["source"]!["capability"]);
        Assert.Equal("path", (string?)archive["relation"]!["protection"]!["relation_role"]);
        var binding = archive["csharp_protection"]!;
        Assert.Equal(nameof(CsharpScanner), (string?)binding["consumer"]);
        Assert.Equal("path", (string?)binding["sink_role"]);
        Assert.Equal("base", (string?)binding["value_role"]);
        Assert.Equal("path_containment_check", (string?)binding["capability"]);
        Assert.Equal("related_capture", (string?)binding["application"]);

        var uploadPath = RuleCatalog.Explain("cwe-434-uploaded-path-to-filesystem-write");
        Assert.Equal("rules/filesystem/relations.yml", (string?)uploadPath["source"]);
    }

    [Fact]
    public void UploadDiscoveryLocatesStorageAndFollowsPathsAcrossFamilies()
    {
        var content = RuleCatalog.List("CWE-434", "csharp", "uploaded_file_content");
        Assert.Contains(content["rules"]!.AsArray(), row => (string?)row!["id"] == "csharp-multipart-section-body"
            && (string?)row["source"] == "rules/upload/streaming.yml");

        var uploadStorage = RuleCatalog.Explain("cwe-434-streamed-content-to-file-storage");
        Assert.Equal("rules/upload/relations.yml", (string?)uploadStorage["source"]);
        Assert.Equal("file_upload", (string?)uploadStorage["relation"]!["sink"]!["capability"]);
        Assert.Equal("content", (string?)uploadStorage["relation"]!["sink"]!["input_roles"]![0]);

        var filename = RuleCatalog.Explain("kotlin-upload-filename");
        Assert.Equal("rules/upload/kotlin-multipart.yml", (string?)filename["source"]);
        Assert.Contains(filename["relations_by_capability"]!.AsArray(), row =>
            (string?)row!["id"] == "cwe-434-uploaded-path-to-filesystem-write" && (string?)row["role"] == "source");
    }

    [Fact]
    public void SourceMoveChangesProvenanceAndPreservesRevisionAndOrder()
    {
        using var repo = Fixture();
        repo.Write("code/a.yml", Rule.Replace("sample-sql", "additional-sql"));
        Build(repo, "before.zip");
        Directory.CreateDirectory(Path.Combine(repo.Root, "database"));
        File.Move(Path.Combine(repo.Root, "code/sql.yml"), Path.Combine(repo.Root, "database/queries.yml"));
        Build(repo, "after.zip");
        using var first = ZipFile.OpenRead(Path.Combine(repo.Root, "before.zip"));
        using var second = ZipFile.OpenRead(Path.Combine(repo.Root, "after.zip"));
        using var before = Read(first, "manifest.json");
        using var after = Read(second, "manifest.json");
        Assert.Equal(before.RootElement.GetProperty("revision").GetString(), after.RootElement.GetProperty("revision").GetString());
        var entries = after.RootElement.GetProperty("rules");
        Assert.Equal("sample-sql", entries[0].GetProperty("id").GetString());
        Assert.Equal("database/queries.yml", entries[0].GetProperty("source").GetString());
        Assert.Equal("additional-sql", entries[1].GetProperty("id").GetString());
    }

    [Fact]
    public void RelationshipMovePreservesExpandedOrderAndRecordsItsNewSource()
    {
        using var repo = Fixture();
        repo.Write("queries/relations.yml", Relations);
        Build(repo, "before.zip");
        repo.Write("shared/source-sets.yml", "request: [http, rpc]");
        int split = Relations.IndexOf("- id: file-path", StringComparison.Ordinal);
        repo.Write("z-database/relations.yml", Relations[Relations.IndexOf("- id: query-path", StringComparison.Ordinal)..split]
            + "\n  strategy: bounded\n");
        repo.Write("queries/relations.yml", Relations[split..]);
        Build(repo, "after.zip");

        using var first = ZipFile.OpenRead(Path.Combine(repo.Root, "before.zip"));
        using var second = ZipFile.OpenRead(Path.Combine(repo.Root, "after.zip"));
        using var firstRows = Read(first, "relations.json");
        using var secondRows = Read(second, "relations.json");
        Assert.Equal(firstRows.RootElement.GetRawText(), secondRows.RootElement.GetRawText());
        using var before = Read(first, "manifest.json");
        using var after = Read(second, "manifest.json");
        Assert.Equal(before.RootElement.GetProperty("revision").GetString(), after.RootElement.GetProperty("revision").GetString());
        Assert.Equal("z-database/relations.yml", after.RootElement.GetProperty("relation_sources").GetProperty("query-path").GetString());
    }

    [Theory]
    [InlineData("query-path")]
    [InlineData("sample-sql")]
    public void RejectsDuplicateRelationshipOrRuleIdAcrossFiles(string id)
    {
        using var repo = Fixture();
        repo.Write("queries/relations.yml", Relations);
        repo.Write("z-database/relations.yml", $$"""
            - id: {{id}}
              source: { capability: http }
              sink: { capability: database_query, input_roles: [query] }
              strategy: bounded
            """);
        var failure = Assert.Throws<InvalidDataException>(() => Build(repo, "test.zip"));
        Assert.Contains($"z-database/relations.yml: {id}: duplicate catalog ID", failure.Message);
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
            case "duplicate": repo.Write("database/duplicate.yml", Rule); break;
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
        var rows = CatalogPack.Current.Read("relations.json").EnumerateArray()
            .Where(row => row.GetProperty("sink").GetProperty("capability").GetString() == "ldap_query").ToArray();
        Assert.Contains(rows, r => Matches(r, "filter", "ldap_filter_encoding"));
        Assert.Contains(rows, r => Matches(r, "distinguished_name", "ldap_distinguished_name_encoding"));
        Assert.All(rows, row =>
        {
            var binding = RuleCatalog.Explain(row.GetProperty("id").GetString()!)["csharp_protection"]!;
            Assert.Equal(nameof(CsharpScanner), (string?)binding["consumer"]);
            Assert.Equal("value", (string?)binding["value_role"]);
            Assert.True(Matches(row, (string)binding["sink_role"]!, (string)binding["capability"]!));
        });

        static bool Matches(JsonElement row, string role, string control) =>
            row.GetProperty("sink").GetProperty("input_roles")[0].GetString() == role &&
            row.GetProperty("protection").GetProperty("capability").GetString() == control &&
            row.GetProperty("protection").GetProperty("relation_role").GetString() == role &&
            row.GetProperty("strategy").GetString() == "bounded_local_value";
    }

    [Theory]
    [InlineData("version", "Unsupported rule catalog version")]
    [InlineData("revision", "revision does not match")]
    [InlineData("section", "checksum mismatch")]
    public void ReaderRejectsIncompatibleOrCorruptPack(string field, string diagnostic)
    {
        using var repo = Fixture();
        Build(repo, "catalog.zip");
        string path = Path.Combine(repo.Root, "catalog.zip");
        using (var zip = ZipFile.Open(path, ZipArchiveMode.Update))
        {
            string entry = field == "section" ? "questions.json" : "manifest.json";
            JsonObject content;
            using (var input = zip.GetEntry(entry)!.Open())
                content = JsonNode.Parse(input)!.AsObject();
            if (field == "version") content["version"] = 999;
            else if (field == "revision") content["revision"] = new string('0', 64);
            else content.Clear();
            zip.GetEntry(entry)!.Delete();
            using var writer = new StreamWriter(zip.CreateEntry(entry).Open());
            writer.Write(content.ToJsonString());
        }
        var pack = CatalogPack.FromFile(path);
        var failure = Assert.Throws<InvalidDataException>(() => pack.Read("questions.json"));
        Assert.Contains(diagnostic, failure.Message);
        var verification = Assert.Throws<InvalidDataException>(pack.Verify);
        Assert.Contains(diagnostic, verification.Message);
    }

    [Theory]
    [InlineData("duplicate")]
    [InlineData("missing")]
    [InlineData("unlisted")]
    public void VerificationRequiresTheExactDeclaredZipEntries(string change)
    {
        using var repo = Fixture();
        Build(repo, "catalog.zip");
        string path = Path.Combine(repo.Root, "catalog.zip");
        CatalogPack.FromFile(path).Verify();
        using (var zip = ZipFile.Open(path, ZipArchiveMode.Update))
        {
            if (change == "missing") zip.GetEntry("questions.json")!.Delete();
            else zip.CreateEntry(change == "duplicate" ? "questions.json" : "extra.json");
        }
        var pack = CatalogPack.FromFile(path);
        Assert.Equal(1, pack.FormatVersion);
        var failure = Assert.Throws<InvalidDataException>(pack.Verify);
        Assert.Contains("ZIP entries do not match", failure.Message);
    }

    [Fact]
    public void VerificationRejectsManifestMembershipThatDiffersFromTheShard()
    {
        using var repo = Fixture();
        repo.Write("code/sql.yml", Rule + "\n" + Rule.Replace("sample-sql", "extra-sql", StringComparison.Ordinal));
        Build(repo, "catalog.zip");
        string path = Path.Combine(repo.Root, "catalog.zip");
        EditManifest(path, manifest =>
        {
            var rules = manifest["rules"]!.AsArray();
            rules.Add(rules[0]!.DeepClone());
            rules.RemoveAt(0);
        });
        var failure = Assert.Throws<InvalidDataException>(CatalogPack.FromFile(path).Verify);
        Assert.Contains("membership does not match", failure.Message);
    }

    [Theory]
    [InlineData("capability")]
    [InlineData("cwe")]
    public void VerificationRejectsRuleMetadataThatDiffersFromTheShard(string field)
    {
        using var repo = Fixture();
        Build(repo, "catalog.zip");
        string path = Path.Combine(repo.Root, "catalog.zip");
        EditManifest(path, manifest =>
        {
            var member = manifest["rules"]![0]!;
            member[field] = field == "capability" ? JsonValue.Create("filesystem_read") : new JsonArray((JsonNode)"CWE-22");
        });
        var failure = Assert.Throws<InvalidDataException>(CatalogPack.FromFile(path).Verify);
        Assert.Contains("metadata does not match rules/javascript.json: sample-sql", failure.Message);
    }

    [Theory]
    [InlineData("missing", "relationship sources do not match")]
    [InlineData("wrong-id", "relationship sources do not match")]
    [InlineData("empty-path", "Invalid catalog relationship source")]
    public void VerificationRejectsInvalidRelationshipSourceMappings(string change, string diagnostic)
    {
        using var repo = Fixture();
        repo.Write("queries/relations.yml", Relations);
        Build(repo, "catalog.zip");
        string path = Path.Combine(repo.Root, "catalog.zip");
        EditManifest(path, manifest =>
        {
            var sources = manifest["relation_sources"]!.AsObject();
            if (change == "empty-path") sources["query-path"] = "";
            else
            {
                sources.Remove("query-path");
                if (change == "wrong-id") sources["other-path"] = "queries/relations.yml";
            }
        });
        var pack = CatalogPack.FromFile(path);
        var failure = Assert.Throws<InvalidDataException>(pack.Verify);
        Assert.Contains(diagnostic, failure.Message);
        Assert.Throws<InvalidDataException>(() => pack.RelationSource("query-path"));
    }

    [Fact]
    public void VerificationAcceptsTheLegacyRelationshipSourceFallback()
    {
        using var repo = Fixture();
        repo.Write("queries/relations.yml", Relations);
        Build(repo, "catalog.zip");
        string path = Path.Combine(repo.Root, "catalog.zip");
        EditManifest(path, manifest => manifest.Remove("relation_sources"));
        var pack = CatalogPack.FromFile(path);
        pack.Verify();
        Assert.Equal("rules/relations/security-paths.yml", pack.RelationSource("query-path"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void VerificationRejectsInvalidAndTruncatedArchives(bool truncated)
    {
        using var repo = Fixture();
        Build(repo, "catalog.zip");
        string path = Path.Combine(repo.Root, "catalog.zip");
        byte[] bytes = truncated ? File.ReadAllBytes(path)[..^22] : "not a ZIP archive"u8.ToArray();
        File.WriteAllBytes(path, bytes);
        Assert.Throws<InvalidDataException>(CatalogPack.FromFile(path).Verify);
    }

    [Fact]
    public void ExternalCatalogReadsUnopenedSectionsFromItsOriginalSnapshot()
    {
        using var repo = Fixture();
        Build(repo, "catalog.zip");
        string path = Path.Combine(repo.Root, "catalog.zip");
        var original = CatalogPack.FromFile(path);
        repo.Write("code/sql.yml", Rule.Replace("sample-sql", "updated-sql", StringComparison.Ordinal));
        Build(repo, "catalog.zip");
        var updated = CatalogPack.FromFile(path);
        File.Delete(path);

        Assert.NotEqual(original.Revision, updated.Revision);
        Parallel.Invoke(
            () => Assert.Equal("sample-sql", original.Read("rules/javascript.json")[0].GetProperty("id").GetString()),
            () => Assert.Equal("Which boundary?", original.Read("questions.json").GetProperty("controls").GetProperty("Write").GetString()),
            () => Assert.Equal("updated-sql", updated.Read("rules/javascript.json")[0].GetProperty("id").GetString()));
    }

    private static JsonDocument Read(ZipArchive archive, string name)
    {
        using var stream = archive.GetEntry(name)!.Open();
        return JsonDocument.Parse(stream);
    }

    private static void EditManifest(string path, Action<JsonObject> edit)
    {
        using var zip = ZipFile.Open(path, ZipArchiveMode.Update);
        var entry = zip.GetEntry("manifest.json")!;
        JsonObject manifest;
        using (var input = entry.Open()) manifest = JsonNode.Parse(input)!.AsObject();
        edit(manifest);
        entry.Delete();
        using var writer = new StreamWriter(zip.CreateEntry("manifest.json").Open());
        writer.Write(manifest.ToJsonString());
    }
}
