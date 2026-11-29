using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class NodeFilePathTests
{
    [Fact]
    public void NodeCopyMoveAndRemovalUseTheOwnedOperands()
    {
        using var repo = new TestRepository();
        repo.Write("notes.ts", """
            import * as fs from 'node:fs';
            import { copyFileSync as copy } from 'node:fs';
            import { rm } from 'node:fs/promises';
            export async function moveNotes(from: string, to: string) {
              fs.copyFileSync(from, to);
              copy(from, to);
              fs.renameSync(from, to);
              await rm(to);
            }
            export function preview(fs: { copyFileSync(from: string, to: string): void }) {
              fs.copyFileSync('incoming.md', 'published.md');
            }
            """);

        var evidence = repo.Evidence().Evidence.OfType<JavaScriptEvidence>().ToArray();
        var reads = evidence.Where(e => e.RuleId == "typescript-filesystem-read").ToArray();
        Assert.Equal(2, reads.Length);
        Assert.All(reads, e =>
        {
            Assert.Equal("from", e.Captures!["path"].Text);
            Assert.Equal("to", e.Captures["destination"].Text);
        });
        var writes = evidence.Where(e => e.RuleId == "typescript-filesystem-write").ToArray();
        Assert.Equal(4, writes.Length);
        Assert.All(writes, e => Assert.Equal("to", e.Captures!["path"].Text));
        var move = Assert.Single(writes, e => e.SymbolResolution?.Canonical == "fs.renameSync");
        Assert.Equal("from", move.Captures!["filesystem_source"].Text);
        Assert.Single(Assert.Single(writes, e => e.SymbolResolution?.Canonical == "fs.promises.rm").Captures!);
    }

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
