using Mehscan.Testing;

namespace Mehscan.JavaScript.Tests;

public sealed class StringReassignmentTests
{
    [Theory]
    [InlineData("(caption.length <= 20) ? caption : caption.substring(0, 20)", true)]
    [InlineData("caption.length > 20 ? caption.slice(0, 20) : caption", true)]
    [InlineData("caption.length <= 20 ? 'Welcome' : 'Greetings'", false)]
    [InlineData("caption.length <= 20 ? caption : defaultLabel.substring(0, 20)", false)]
    public void TracksTheSameValueThroughABoundedLengthChoice(string reassignment, bool linked)
    {
        using var repo = new TestRepository();
        repo.Write("welcome.ts", $$"""
            export function show(req: any, sequelize: any) {
              if (req.query.label !== 'Welcome') return;
              const defaultLabel = 'Greetings';
              let caption = req.query.label;
              caption = {{reassignment}};
              return sequelize.query("SELECT '" + caption + "' AS caption");
            }
            """);

        var report = repo.Evidence();
        var sink = Assert.Single(report.Evidence.OfType<JavaScriptEvidence>(), e => e.RuleId == "typescript-database-query");
        var flows = (report.SecurityPaths ?? []).Where(p => p.SinkEvidenceId == sink.Id).ToArray();
        if (linked)
        {
            var flow = Assert.Single(flows);
            Assert.Contains("node_value_preserving_reassignment_is_syntactic", flow.UncertaintyReasons!);
            Assert.Null(flow.ProtectionEvidenceIds);
        }
        else
            Assert.Empty(flows);
    }
}
