using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string ResponseRedirect = "csharp-http-redirect", ControllerRedirect = "csharp-controller-http-redirect",
        LocalCheck = "csharp-redirect-destination-validation", LocalUrl = "csharp-local-url-generation", LocalHelper = "csharp-local-redirect-helper-summary";
    public static readonly string[] RedirectRuleIds = [ResponseRedirect, ControllerRedirect, LocalCheck, LocalUrl, LocalHelper];
    private static readonly Lazy<List<RulePattern>> RedirectPatterns = new(() => RuleCatalog.Compile([Language.Csharp],
        name => name.Replace('\\', '/') is "rules/cwe-601/redirect.yml" or "rules/cwe-601/redirect-validation.yml",
        id => id is ResponseRedirect or ControllerRedirect or LocalCheck)[Language.Csharp]);
    private readonly List<(int Site, int Value, DotnetEvidence Item)> redirectControls = [];

    public void CollectRedirects()
    {
        if (tree.Source.IndexOf("Redirect"u8) < 0 && tree.Source.IndexOf("Url"u8) < 0) return;
        List<(int Site, int Value, RuleDefinition Rule)> sinks = [];
        foreach (var hit in Scanner.Matches(tree, source, RedirectPatterns.Value, true, null))
        {
            if (hit.Matcher.CaptureFirstNode(hit.Rule.Captures["location"]) is not int value) continue;
            if (hit.Rule.Definition.Id != LocalCheck) sinks.Add((hit.Node, value, hit.Rule.Definition));
            else
            {
                var item = AddCatalogObservation(hit);
                if (Usable(item)) redirectControls.Add((hit.Node, value, item));
            }
        }
        HashSet<string> helpers = new(StringComparer.Ordinal);
        if (tree.Source.IndexOf("Url"u8) >= 0)
        {
            foreach (int method in methods)
            {
                bool found = false;
                for (int n = method + 1; n < tree[method].Next; n++)
                {
                    if (Kind(n) != "return_statement") continue;
                    int value = Named(n).FirstOrDefault(-1);
                    if (value < 0) continue;
                    if (!LocalUrlExpression(value)) { found = false; break; }
                    found = true;
                }
                if (found) helpers.Add(Name(method));
            }
            foreach (int call in invocations)
            {
                bool helper = helpers.Contains(Text(tree.Field(call, "function")).Trim());
                if (!helper && !LocalUrlExpression(call)) continue;
                var item = AddObservation(call, call, helper ? LocalHelper : LocalUrl, "validation", "redirect_destination_validation", "location",
                    ["CWE-601"], ["http", "redirect", "local-destination", "value-generation"], "mehscan csharp-mainstream-summary 1", "medium", includeLiteral: false);
                if (Usable(item)) redirectControls.Add((call, call, item));
            }
        }
        redirectControls.Sort((a, b) => a.Site != b.Site ? a.Site.CompareTo(b.Site) : string.CompareOrdinal(a.Item.RuleId, b.Item.RuleId));
        foreach (var (site, value, rule) in sinks)
        {
            string[] tags = ReviewLanguageOperand(Text(value).Trim(), Literal(value)) ? [.. rule.Tags, "review-origin:decision-critical", "review-language:csharp"] : rule.Tags;
            AddObservation(site, value, rule.Id, rule.Kind, rule.Capability, "location", rule.Cwe, tags, "ast-grep 0.45.1", rule.Confidence, version: rule.Version);
        }
    }

    private bool LocalUrlExpression(int site)
    {
        if (Kind(site) != "invocation_expression") return false;
        string fn = Compact(Text(tree.Field(site, "function")));
        if (fn is not ("Url.Action" or "Url.Content")) return false;
        var args = Named(tree.Field(site, "arguments")).ToArray();
        if (fn == "Url.Action") return args.Length is 1 or 2 && !Compact(Text(site)).Contains("protocol:") && !Compact(Text(site)).Contains("host:");
        if (args.Length != 1) return false;
        string value = Compact(Text(args[0]));
        return value.StartsWith("\"~/", StringComparison.Ordinal) || value.StartsWith("@\"~/", StringComparison.Ordinal);
    }

    private DotnetEvidence[]? RedirectProtections(int target)
    {
        if (redirectControls.Count == 0) return null;
        var found = redirectControls.Where(c => tree[c.Value].Start == tree[target].Start && tree[c.Value].End == tree[target].End ||
            Compact(Text(c.Value)) == Compact(Text(target)) && GuardCovers(c.Site, target, redirect: true)).Select(c => c.Item).ToArray();
        return found.Length == 0 ? null : found;
    }

    private PathStep? RedirectPresence(int target, int scope)
    {
        int call = tree.Ancestors(target).TakeWhile(n => n != scope).FirstOrDefault(n => Kind(n) == "invocation_expression" &&
            (Compact(Text(n)).StartsWith("Redirect(", StringComparison.Ordinal) || Compact(Text(n)).Contains(".Redirect(")), -1);
        if (call < 0) return null;
        int guard = tree.Ancestors(call).TakeWhile(n => n != scope).FirstOrDefault(n => Kind(n) == "if_statement" && ContainsNode(tree.Field(n, "consequence"), call), -1);
        if (guard < 0) return null;
        int condition = tree.Field(guard, "condition");
        string test = Compact(Text(condition)).TrimStart('(').TrimEnd(')'), value = Compact(Text(target));
        if (test != value + "!=null" && test != "null!=" + value && test != value + "isnotnull") return null;
        return new("ineffective_protection", source.Locate(tree[condition].Start, tree[condition].End), null, "presence check does not constrain redirect destination");
    }
}
