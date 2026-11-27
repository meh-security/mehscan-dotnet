// ast-grep configuration operators used by the bundled outline catalogs.
using System.Text;
using System.Text.RegularExpressions;
using YamlDotNet.RepresentationModel;

namespace AstGrep;

internal sealed class MatchContext(SyntaxTree tree)
{
    private readonly Dictionary<Pattern, Pattern.Matcher> patterns = [];
    private readonly List<(string Name, CaptureRange Range)> captures = [];
    internal SyntaxTree Tree => tree;
    internal int Checkpoint => captures.Count;
    internal void Restore(int checkpoint) => captures.RemoveRange(checkpoint, captures.Count - checkpoint);
    internal string Value(string name)
    {
        foreach (var value in captures)
            if (value.Name == name) return Text(value.Range);
        return "";
    }
    private string Text(CaptureRange range) => Encoding.UTF8.GetString(tree.Source[range.Start..range.End]);

    internal bool Match(Pattern pattern, int node)
    {
        if (pattern.RootKind is {} kind && tree[node].Kind != kind) return false;
        if (!patterns.TryGetValue(pattern, out var matcher)) patterns.Add(pattern, matcher = pattern.ForTree(tree));
        if (!matcher.Matches(node)) return false;
        foreach (var name in pattern.Variables.Keys)
        {
            if (matcher.Capture(name) is not {} range) continue;
            int existing = captures.FindIndex(c => c.Name == name);
            if (existing < 0) captures.Add((name, range));
            else if (captures[existing].Range != range && Text(captures[existing].Range) != Text(range)) return false;
        }
        return true;
    }
}

internal sealed class ConfiguredRule
{
    private delegate bool Check(MatchContext context, int index);
    private readonly Check[] checks;

    public ConfiguredRule(Language language, YamlMappingNode map)
    {
        var steps = new List<Check>();
        foreach (var key in map.Children.Keys)
            if (key.ToString() is not ("kind" or "pattern" or "regex" or "all" or "any" or "not" or "has" or "inside" or "field" or "stopBy"))
                throw new InvalidDataException($"Unsupported outline matcher '{key}'");

        if (map.Children.TryGetValue("kind", out var kind))
        {
            string name = kind.ToString();
            steps.Add((c, n) => c.Tree.KindName(n) == name);
        }
        if (map.Children.TryGetValue("pattern", out var value))
        {
            var pattern = value is YamlMappingNode contextual
                ? new Pattern(language, contextual["context"].ToString(), contextual["selector"].ToString())
                : new Pattern(language, value.ToString());
            steps.Add((c, n) => c.Match(pattern, n));
        }
        if (map.Children.TryGetValue("regex", out var regexValue))
        {
            var regex = new Regex(regexValue.ToString(), RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
            steps.Add((c, n) => regex.IsMatch(Encoding.UTF8.GetString(c.Tree.Text(n))));
        }
        foreach (string op in new[] { "all", "any" })
        {
            if (!map.Children.TryGetValue(op, out var list)) continue;
            var rules = ((YamlSequenceNode)list).Cast<YamlMappingNode>().Select(v => new ConfiguredRule(language, v)).ToArray();
            steps.Add((c, n) => op == "all" ? rules.All(r => r.Matches(c, n)) : rules.Any(r => r.Matches(c, n)));
        }
        if (map.Children.TryGetValue("not", out var excluded))
        {
            var rule = new ConfiguredRule(language, (YamlMappingNode)excluded);
            steps.Add((c, n) =>
            {
                int save = c.Checkpoint;
                bool found = rule.Matches(c, n);
                c.Restore(save);
                return !found;
            });
        }
        foreach (string op in new[] { "has", "inside" })
        {
            if (!map.Children.TryGetValue(op, out var nested)) continue;
            var relation = (YamlMappingNode)nested;
            var rule = new ConfiguredRule(language, relation);
            string? field = relation.Optional("field")?.ToString();
            bool deep = relation.Optional("stopBy")?.ToString() == "end";
            steps.Add((c, n) => op == "has" ? Has(c, n, rule, field, deep) : Inside(c, n, rule, field, deep));
        }
        checks = steps.ToArray();
    }

    public bool Matches(MatchContext context, int index)
    {
        int save = context.Checkpoint;
        foreach (var check in checks)
            if (!check(context, index)) { context.Restore(save); return false; }
        return true;
    }

    private static bool Has(MatchContext c, int n, ConfiguredRule rule, string? field, bool deep)
    {
        var tree = c.Tree;
        for (int child = n + 1; child < tree[n].Next; child = tree[child].Next)
        {
            if (field != null && tree.FieldName(child) != field) continue;
            int end = deep ? tree[child].Next : child + 1;
            for (int i = child; i < end; i++)
                if (rule.Matches(c, i)) return true;
        }
        return false;
    }

    private static bool Inside(MatchContext c, int n, ConfiguredRule rule, string? field, bool deep)
    {
        var tree = c.Tree;
        for (int p = tree[n].Parent; p >= 0; n = p, p = tree[p].Parent)
        {
            if ((field == null || tree.FieldName(n) == field) && rule.Matches(c, p)) return true;
            if (!deep) break;
        }
        return false;
    }
}

internal static class YamlFields
{
    internal static YamlNode? Optional(this YamlMappingNode map, string field) =>
        map.Children.TryGetValue(field, out var value) ? value : null;
}
