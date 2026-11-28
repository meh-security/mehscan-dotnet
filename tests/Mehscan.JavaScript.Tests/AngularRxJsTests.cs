using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class AngularRxJsTests
{
    [Theory]
    [InlineData("notes", true)]
    [InlineData("labels", false)]
    public void RxJsJoinFollowsOnlyTheServiceSlotIntoALocalHelper(string rendered, bool linked)
    {
        using var repo = new TestRepository();
        repo.Write("card.ts", $$"""
            import { DomSanitizer } from '@angular/platform-browser';
            import { forkJoin as combine } from 'rxjs';

            class Card {
              constructor(private sanitizer: DomSanitizer) {}
              load() {
                const pages = this.productService.search();
                const chrome = this.staticLabels();
                combine([chrome, pages]).subscribe({ next: ([labels, notes]) => this.render({{rendered}}) });
              }
              render(rows: string[]) {
                this.sanitizer.bypassSecurityTrustHtml(rows[0]);
              }
            }
            """);

        AssertFlow(repo, linked, "angular_rxjs_fork_join_slot_is_syntactic");
    }

    [Theory]
    [InlineData("", true)]
    [InlineData("this.rows = [];", false)]
    [InlineData("const notes = { caption: 'Welcome' };", false)]
    public void RxJsLoopUsesTheDominatingAssignmentAndRespectsShadowing(string inside, bool linked)
    {
        using var repo = new TestRepository();
        repo.Write("labels.ts", $$"""
            import { DomSanitizer } from '@angular/platform-browser';

            class Labels {
              constructor(private sanitizer: DomSanitizer) {}
              load() {
                this.feedbackService.find().subscribe(received => {
                  this.rows = received;
                  {{(inside.StartsWith("this", StringComparison.Ordinal) ? inside : "")}}
                  for (const notes of this.rows) {
                    {
                      {{(inside.StartsWith("const", StringComparison.Ordinal) ? inside : "")}}
                      this.sanitizer.bypassSecurityTrustHtml(notes.caption);
                    }
                  }
                });
              }
            }
            """);

        AssertFlow(repo, linked, "angular_rxjs_loop_alias_is_syntactic");
    }

    private static void AssertFlow(TestRepository repo, bool linked, string reason)
    {
        var report = repo.Evidence();
        var sink = Assert.Single(report.Evidence.OfType<JavaScriptEvidence>(), e => e.RuleId == "typescript-angular-html-trust-bypass");
        var flows = (report.SecurityPaths ?? []).Where(p => p.SinkEvidenceId == sink.Id).ToArray();
        if (!linked)
        {
            Assert.Empty(flows);
            return;
        }
        var path = Assert.Single(flows);
        Assert.Equal("unknown", path.State);
        Assert.Contains(reason, path.UncertaintyReasons!);
    }
}
