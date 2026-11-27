// Adapted from the bundled ast-grep outline extractors (MIT).
using System.Collections.Concurrent;
using System.Text;
using System.Text.RegularExpressions;
using YamlDotNet.RepresentationModel;

namespace AstGrep;

public sealed record OutlineEntry(string Name, string SymbolType, string Signature, int Node, string? Parent,
    bool IsImport, bool IsExported, bool? IsPublic);

public static partial class Outline
{
    private static readonly ConcurrentDictionary<Language, Rule[]> rules = [];
    private sealed record Rewrite(string Target, string Source, Regex Replace, string By);
    private sealed record Rule(string Id, string[] Parents, ConfiguredRule Matcher, string Name, string Type,
        string? Signature, Rewrite[] Transforms, Predicate Import, Predicate Export, Predicate Public);
    private sealed record Predicate(bool Default, ConfiguredRule? Rule)
    {
        public bool Evaluate(MatchContext context, int index) => Rule?.Matches(context, index) ?? Default;
    }

    [GeneratedRegex(@"\$([A-Z_][A-Z0-9_]*)")]
    private static partial Regex TemplateVariable();

    public static IEnumerable<OutlineEntry> Extract(SyntaxTree tree)
    {
        var extractors = rules.GetOrAdd(tree.Language, Load);
        var items = extractors.Where(r => r.Parents.Length == 0).ToArray();
        var members = extractors.SelectMany(r => r.Parents.Select(p => (Parent: p, Rule: r)))
            .ToLookup(pair => pair.Parent, pair => pair.Rule);
        var context = new MatchContext(tree);
        for (int i = 0; i < tree.Count;)
        {
            context.Restore(0);
            var item = Array.Find(items, r => r.Matcher.Matches(context, i));
            if (item == null) { i++; continue; }
            var entry = Render(item, context, i, null);
            yield return entry;
            int end = tree[i].Next;
            if (members.Contains(item.Id))
                for (int j = i + 1; j < end;)
                {
                    context.Restore(0);
                    var member = members[item.Id].FirstOrDefault(r => r.Matcher.Matches(context, j));
                    if (member == null) { j++; continue; }
                    yield return Render(member, context, j, entry.Name);
                    j = tree[j].Next;
                }
            i = end;
        }
    }

    private static OutlineEntry Render(Rule rule, MatchContext context, int index, string? parent)
    {
        var values = new Dictionary<string, string>();
        string Expand(string template) => TemplateVariable().Replace(template, m =>
        {
            string key = m.Groups[1].Value;
            return values.TryGetValue(key, out var value) ? value : context.Value(key);
        });
        foreach (var change in rule.Transforms)
            values[change.Target] = change.Replace.Replace(Expand(change.Source), change.By);
        string signature;
        if (rule.Signature != null) signature = Expand(rule.Signature);
        else
        {
            var text = context.Tree.Text(index);
            int end = text.IndexOf((byte)'\n');
            signature = Encoding.UTF8.GetString(end < 0 ? text : text[..end]).Trim();
        }
        return new(Expand(rule.Name), rule.Type, signature, index, parent,
            parent == null && rule.Import.Evaluate(context, index), parent == null && rule.Export.Evaluate(context, index),
            parent == null ? null : rule.Public.Evaluate(context, index));
    }

    private static Rule[] Load(Language language)
    {
        string catalog = (language == Language.Tsx ? Language.Typescript : language).ToString().ToLowerInvariant();
        using var reader = new StreamReader(typeof(Outline).Assembly.GetManifestResourceStream($"outline/{catalog}.yml")!);
        var yaml = new YamlStream();
        yaml.Load(reader);
        var result = new List<Rule>();
        foreach (var document in yaml.Documents)
        {
            var map = (YamlMappingNode)document.RootNode;
            if (!string.Equals(language.ToString(), map["language"].ToString(), StringComparison.OrdinalIgnoreCase)) continue;
            var parents = map.Optional("parentRuleIds") as YamlSequenceNode;
            var transforms = new List<Rewrite>();
            if (map.Optional("transform") is YamlMappingNode changes)
                foreach (var (target, transform) in changes)
                {
                    var replace = (YamlMappingNode)transform["replace"];
                    transforms.Add(new(target.ToString(), replace["source"].ToString(),
                        new Regex(replace["replace"].ToString(), RegexOptions.CultureInvariant), replace["by"].ToString()));
                }
            Predicate Flag(string name, bool fallback) => map.Optional(name) switch
            {
                YamlMappingNode rule => new(false, new ConfiguredRule(language, rule)),
                YamlScalarNode value => new(bool.Parse(value.ToString()), null),
                _ => new(fallback, null)
            };
            result.Add(new(map["id"].ToString(), parents?.Select(p => p.ToString()).ToArray() ?? [],
                new(language, (YamlMappingNode)map["rule"]), map["name"].ToString(),
                map["symbolType"].ToString() switch { "typeParameter" => "type_parameter", "enumMember" => "enum_member", var type => type },
                map.Optional("signature")?.ToString(), transforms.ToArray(),
                Flag("isImport", false), Flag("isExported", true), Flag("isPublic", true)));
        }
        return result.ToArray();
    }
}
