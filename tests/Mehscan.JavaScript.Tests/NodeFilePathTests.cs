using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class NodeFilePathTests
{
    [Theory]
    [InlineData("import * as paths from 'node:path';", true)]
    [InlineData("const paths = { join: () => 'notes/welcome.txt', normalize: () => 'welcome.txt' };", false)]
    [InlineData("let paths = require('node:path'); paths = localPaths;", false)]
    public void TracksRequestProvenanceThroughBoundNodePathOperations(string binding, bool linked)
    {
        using var repo = new TestRepository();
        repo.Write("notes.ts", $$"""
            import { readFileSync } from 'node:fs';
            {{binding}}
            export function readNote(req: any) {
              const file = req.query.note;
              if (file !== 'welcome.txt') return '';
              const key = paths.normalize(file.replace('WELCOME', 'welcome'));
              const full = paths.join('notes', key);
              return readFileSync(full, 'utf8');
            }
            """);

        var report = repo.Evidence();
        var sink = Assert.Single(report.Evidence.OfType<JavaScriptEvidence>(), e => e.RuleId == "typescript-filesystem-read");
        var paths = (report.SecurityPaths ?? []).Where(p => p.SinkEvidenceId == sink.Id).ToArray();
        if (!linked)
        {
            Assert.Empty(paths);
            return;
        }
        var path = Assert.Single(paths);
        Assert.Equal("unknown", path.State);
        Assert.Contains("node_path_transform_is_syntactic", path.UncertaintyReasons!);
        Assert.Contains(path.Steps, step => step.Symbol == "path.normalize");
    }
}
