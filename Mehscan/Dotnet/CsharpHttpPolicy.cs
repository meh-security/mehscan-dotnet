using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    public static readonly string[] HttpPolicyRuleIds = ["csharp-http-entrypoint", "csharp-authentication-middleware",
        "csharp-authorization-policy", "csharp-cookie-secure-flag", "csharp-cookie-httponly-flag"];
    private static readonly Lazy<PatternSet<RulePattern>> HttpPolicyPatterns = new(() => RuleCatalog.Compile([Language.Csharp],
        name => name.Replace('\\', '/') is "rules/cwe-306/http-entrypoints-authentication.yml" or "rules/cwe-862/authorization-guards.yml" or
            "rules/cwe-614/cookie-security.yml", id => HttpPolicyRuleIds.Contains(id))[Language.Csharp]);

    public void CollectHttpPolicy()
    {
        foreach (var hit in Scanner.Matches(tree, source, HttpPolicyPatterns.Value, true, null))
            AddCatalogObservation(hit);
    }

    private DotnetEvidence AddCatalogObservation(Scanner.Hit hit)
    {
        var rule = hit.Rule.Definition;
        Dictionary<string, SourceMatch>? captures = null;
        Dictionary<string, LiteralFact>? literals = null;
        foreach (var (role, variable) in hit.Rule.Captures)
        {
            if (hit.Matcher.CaptureFirstNode(variable) is not int node) continue;
            (captures ??= []).Add(role, Capture(node));
            (literals ??= []).Add(role, Literal(node));
        }
        int owner = EnclosingMethod(hit.Node);
        var item = new DotnetEvidence(EvidenceId.For(file.Relative, rule.Id, tree[hit.Node].Start, tree[hit.Node].End), rule.Id,
            rule.Kind, rule.Capability, hit.Location, owner < 0 ? null : Name(owner), captures, rule.Cwe, rule.Tags, rule.Confidence,
            new("ast", "ast-grep 0.45.1", rule.Version), new(false, Reach(hit.Node), (regions ??= new(source.Bytes)).At(tree[hit.Node].Start, tree[hit.Node].End), literals));
        Evidence.Add(item);
        return item;
    }
}
