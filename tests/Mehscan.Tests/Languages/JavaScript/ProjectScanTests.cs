using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class ProjectScanTests
{
    [Fact]
    public void MalformedModulesCannotSupplyRuntimeReexports()
    {
        using var repo = new TestRepository();
        repo.Write("notes.ts", "import fs from 'node:fs'; export function read(path: string) { return fs.readFileSync(path); }");
        repo.Write("types.ts", "export interface Note { title: string }");
        const string barrel = "export type * from './types'; export { read } from './notes';";
        repo.Write("valid.ts", barrel);
        repo.Write("broken.ts", barrel + " const missing = ;");
        repo.Write("untyped.js", barrel);
        foreach (string module in new[] { "valid", "broken", "untyped.js" })
            repo.Write($"{module}-caller.ts", $$"""
                import { read } from './{{module}}';
                export function show(req: any) { return read(req.query.note); }
                """);

        var report = repo.Evidence(workers: 3);
        var summary = Assert.Single(report.Evidence.OfType<JavaScriptEvidence>(), e => e.RuleId == "typescript-parameter-sink-summary");
        Assert.Equal("valid-caller.ts", summary.Location.Path);
        Assert.Contains(report.Evidence.OfType<JavaScriptEvidence>(), e => e.RuleId == "typescript-filesystem-read" && e.Location.Path == "notes.ts");
    }

    [Fact]
    public void DefaultYamlLoaderUsesTheNearestDeclaredPackageVersion()
    {
        using var repo = new TestRepository();
        using var artifacts = new TestRepository();
        repo.Write("package.json", """{"dependencies":{"js-yaml":"^4.1.0"}}""");
        repo.Write("legacy/package.json", """{"dependencies":{"js-yaml":"^3.14.1"}}""");
        const string source = """
            import yaml from 'js-yaml';
            export function read(data: string) { return yaml.load(data); }
            """;
        repo.Write("default.ts", source);
        repo.Write("legacy/read.ts", source);
        repo.Write("custom.ts", """
            import yaml from 'js-yaml';
            export function read(data: string, schema: object) { return yaml.load(data, { schema }); }
            """);

        Assert.Equal(3, repo.Evidence().Evidence.OfType<JavaScriptEvidence>().Count(e => e.RuleId == "typescript-yaml-deserialization"));
        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(repo.Root, inventory, false, null, null, null, out _);
        var entries = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive"))["entries"]!.AsArray();
        Assert.Equal(["custom.ts", "legacy/read.ts"], entries.Where(e => (string?)e?["rule_id"] == "typescript-yaml-deserialization")
            .Select(e => (string?)e?["path"]).Order());
    }

    [Fact]
    public void ExpressPathCarriesTheRequestOperandThroughTheLocalBinding()
    {
        using var repo = new TestRepository();
        repo.Write("service.ts", """
            import express from "express";
            const server = express();
            server.get("/welcome", (req, res) => {
                const label = req.query.label;
                res.send(label);
            });
            """);

        var report = repo.Evidence();
        var evidence = report.Evidence.OfType<JavaScriptEvidence>().ToArray();
        var path = Assert.Single(report.SecurityPaths!);
        var source = Assert.Single(evidence, e => e.Id == path.SourceEvidenceId);
        var sink = Assert.Single(evidence, e => e.Id == path.SinkEvidenceId);
        Assert.Equal("typescript-http-request-data", source.RuleId);
        Assert.Equal("typescript-html-output", sink.RuleId);
        Assert.Equal("label", sink.Captures!["content"].Text);
        Assert.Equal(["source", "assignment", "sink"], path.Steps.Select(s => s.Kind));
        Assert.Equal([4, 4, 5], path.Steps.Select(s => s.Location.Start.Line));
    }

    [Fact]
    public void ImpactScanKeepsProjectContextOutOfReportedCoverage()
    {
        using var repo = new TestRepository();
        repo.Write("web/view.ts", """
            export function show(value: string) {
                document.body.innerHTML = value;
            }
            """);
        repo.Write("shared/independent.ts", """
            export function render(value: string) {
                document.body.innerHTML = value;
            }
            """);

        var report = repo.Evidence(repo.Changes("impact", new ChangedFile("web/view.ts", "modified")));
        Assert.Equal("impact_scope", report.ImpactScope?.ResultPolicy);
        Assert.Equal("web/view.ts", Assert.Single(report.Coverage).Path);
        Assert.Equal("web/view.ts", Assert.IsType<JavaScriptEvidence>(Assert.Single(report.Evidence)).Location.Path);
    }

    [Fact]
    public void TypeScriptPrefersExactMappingsAndRejectsPathsOutsideTheRepository()
    {
        using var repo = new TestRepository();
        repo.Write("app/tsconfig.json", """
            {
                "compilerOptions": {
                    "paths": {
                        "@panel/*": ["./fallback/*"],
                        "@panel/theme": ["./preferred/theme", "./backup/theme"]
                    }
                }
            }
            """);
        var imports = new JavaScriptImports(repo.Repository.Discover());

        Assert.Equal(["app/preferred/theme", "app/backup/theme"], imports.Candidates("app/src/main.ts", "@panel/theme"));
        Assert.Equal(["app/fallback/color"], imports.Candidates("app/src/main.ts", "@panel/color"));
        Assert.Empty(imports.Candidates("app/src/main.ts", "../../../outside"));
        Assert.Empty(imports.Candidates("tools/main.ts", "@panel/theme"));
    }

    [Fact]
    public void WorkspaceExportsChooseTheImportOrRequireEntry()
    {
        using var repo = new TestRepository();
        repo.Write("package.json", """{"workspaces":["modules/*"]}""");
        repo.Write("modules/text/package.json", """
            {
                "name": "@demo/text",
                "exports": {
                    ".": {
                        "import": "./format.mjs",
                        "require": "./format.cjs"
                    }
                }
            }
            """);
        var imports = new JavaScriptImports(repo.Repository.Discover());

        Assert.Equal(["modules/text/format.mjs"], imports.Candidates("app/main.mjs", "@demo/text"));
        Assert.Equal(["modules/text/format.cjs"], imports.Candidates("app/main.cjs", "@demo/text", commonJs: true));
        Assert.Empty(imports.Candidates("app/main.mjs", "@demo/text/private"));
    }
}
