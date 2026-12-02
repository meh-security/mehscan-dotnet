using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class NavigationTests
{
    [Fact]
    public void ImportQueriesResolveSourceAliasesAndReportExternalAndMissingModules()
    {
        using var repo = new TestRepository();
        repo.Write("tsconfig.json", """{"compilerOptions":{"paths":{"@app/*":["src/*"]}}}""");
        repo.Write("src/owner.ts", """
            import { inner } from './inner.js';
            import { exported } from '@app/barrel';
            import './missing';
            import { readFile } from 'node:fs';
            """);
        repo.Write("src/inner.ts", "export const inner = 1;");
        repo.Write("src/barrel/index.ts", "export { inner as exported } from '../inner.js';");
        var navigation = new JavaScriptNavigation(repo.Repository);

        var imports = navigation.ImportTargets("./src/owner.ts");
        Assert.Equal("get_import_targets", imports.Operation);
        Assert.Equal(new[] { ("source", "src/inner.ts"), ("source", "src/barrel/index.ts"), ("unresolved", null), ("external", null) },
            imports.Results.Select(row => (row.Status, row.SourcePath)));
        Assert.Equal(2, imports.Results[1].Import.Location.Start.Line);
        Assert.Throws<ArgumentException>(() => navigation.ImportTargets("../outside.ts"));
    }

    [Fact]
    public void ExportQueriesFollowAliasesAndParseOnlyReachedFiles()
    {
        using var repo = new TestRepository();
        repo.Write("barrel.ts", "export * from './bridge.js';");
        repo.Write("bridge.ts", "import renamed from './base.js'; export { renamed as value };");
        repo.Write("base.ts", "export default function original() { return 42; }");
        repo.Write("unrelated.ts", "unparseable {|");
        var navigation = new JavaScriptNavigation(repo.Repository);

        var query = navigation.ExportTarget("barrel.ts", "value");
        Assert.False(query.Truncated);
        Assert.Equal("unique_source_candidate", (string?)query.Results["status"]);
        Assert.Equal("base.ts", (string?)query.Results["candidate"]?["path"]);
        Assert.Equal("original", (string?)query.Results["candidate"]?["name"]);
        Assert.Equal(["barrel.ts", "base.ts", "bridge.ts"], query.Results["parsed_files"]!.AsArray().Select(n => (string?)n));
    }

    [Fact]
    public void ExportQueriesDistinguishAmbiguityCyclesAndReassignment()
    {
        using var repo = new TestRepository();
        repo.Write("stars.js", "export * from './a.js'; export * from './b.js';");
        repo.Write("a.js", "export const value = 1;");
        repo.Write("b.js", "export const value = 2;");
        repo.Write("cycle.js", "export { value } from './cycle.js';");
        repo.Write("writes.js", "let value = 1; value = 2; export { value };");
        var navigation = new JavaScriptNavigation(repo.Repository);

        var ambiguous = navigation.ExportTarget("stars.js", "value").Results;
        Assert.True((bool?)ambiguous["ambiguous"]);
        Assert.Null(ambiguous["candidate"]);
        Assert.Equal("unresolved_or_ambiguous", (string?)ambiguous["status"]);

        var cycle = navigation.ExportTarget("cycle.js", "value").Results;
        Assert.True((bool?)cycle["resolver_incomplete"]);
        Assert.Null(cycle["candidate"]);
        var replaced = navigation.ExportTarget("writes.js", "value").Results;
        Assert.Equal("reassigned_or_unsupported", (string?)Assert.Single(replaced["gaps"]!.AsArray())?["reason"]);
        Assert.Null(replaced["candidate"]);
    }

    [Fact]
    public void ExportQueryStopsAtTheDepthLimit()
    {
        using var repo = new TestRepository();
        for (int i = 0; i < 8; i++) repo.Write($"step{i}.ts", $"export {{value}} from './step{i + 1}.js';");
        repo.Write("step8.ts", "export const value = 1;");

        var query = new JavaScriptNavigation(repo.Repository).ExportTarget("step0.ts", "value");
        Assert.True(query.Truncated);
        Assert.Null(query.Results["candidate"]);
        Assert.Equal("depth_or_node_bound", (string?)Assert.Single(query.Results["gaps"]!.AsArray())?["reason"]);
    }
}
