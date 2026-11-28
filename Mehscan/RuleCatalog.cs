using AstGrep;
using System.Reflection;
using YamlDotNet.RepresentationModel;

namespace Mehscan;

internal sealed record RuleSymbol(string Canonical, Dictionary<string, int> Captures);
internal sealed record RuleDefinition(string Id, string Kind, string Capability, string Confidence, int Version, string[] Cwe, string[] Tags, RuleSymbol[] Symbols);
internal sealed record RulePattern(RuleDefinition Definition, Pattern Pattern, Dictionary<string, string> Captures);

internal sealed record RuleGuidance(string Title, string Note, string[] Investigate, string[] Verify, string[] Exclude);

internal static class RuleCatalog
{
    private static string[] Values(YamlMappingNode rule, string name) =>
        rule.Children.TryGetValue(name, out var list) ? ((YamlSequenceNode)list).Select(node => node.ToString()).ToArray() : [];

    internal static readonly Lazy<Dictionary<string, (Language Language, string[] Cwes, string[] Guidance)>> Metadata = new(() =>
        ReadRules(null).ToDictionary(rule => rule["id"].ToString(), rule =>
            (Enum.Parse<Language>(rule["language"].ToString(), true), Values(rule, "cwe"), rule.Children.TryGetValue("ai", out var ai) ? Values((YamlMappingNode)ai, "investigate") : []), StringComparer.Ordinal));

    internal static readonly Lazy<Dictionary<string, RuleGuidance>> ReviewGuides = new(() =>
        ReadRules(null).ToDictionary(r => r["id"].ToString(), r =>
        {
            var ai = (YamlMappingNode)r["ai"];
            return new RuleGuidance(r["title"].ToString(), r["provenance"]["note"].ToString(), Values(ai, "investigate"), Values(ai, "verify"), Values(ai, "exclude"));
        }, StringComparer.Ordinal));

    // The relation catalog describes which source capabilities are eligible for each sink.
    internal static readonly Lazy<Dictionary<string, HashSet<string>>> RelationSources = new(() =>
    {
        using var stream = typeof(RuleCatalog).Assembly.GetManifestResourceStream("security-paths.yml")!;
        using var reader = new StreamReader(stream);
        var yaml = new YamlStream();
        yaml.Load(reader);
        var result = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (YamlMappingNode relation in (YamlSequenceNode)yaml.Documents.Single().RootNode)
        {
            string sink = relation["sink"]["capability"].ToString();
            var source = (YamlMappingNode)relation["source"];
            if (!result.TryGetValue(sink, out var capabilities)) result.Add(sink, capabilities = new(StringComparer.Ordinal));
            if (source.Children.TryGetValue("capability", out var single)) capabilities.Add(single.ToString());
            capabilities.UnionWith(Values(source, "capabilities"));
        }
        return result;
    });

    private static IEnumerable<YamlMappingNode> ReadRules(Func<string, bool>? acceptCatalog)
    {
        Assembly assembly = typeof(RuleCatalog).Assembly;
        foreach (string name in assembly.GetManifestResourceNames().Where(n => n.StartsWith("rules/", StringComparison.Ordinal)).Order(StringComparer.Ordinal))
        {
            if (acceptCatalog != null && !acceptCatalog(name)) continue;
            using var stream = assembly.GetManifestResourceStream(name)!;
            using var reader = new StreamReader(stream);
            var yaml = new YamlStream();
            yaml.Load(reader);
            foreach (YamlMappingNode rule in (YamlSequenceNode)yaml.Documents.Single().RootNode) yield return rule;
        }
    }

    public static Dictionary<Language, PatternSet<RulePattern>> Compile(HashSet<Language> requested, Func<string, bool>? acceptCatalog = null, Func<string, bool>? acceptRule = null, bool includeSymbols = false)
    {
        var rules = requested.ToDictionary(language => language, _ => new List<RulePattern>());
        if (requested.Count == 0) return [];
        foreach (var rule in ReadRules(acceptCatalog))
        {
            var language = Enum.Parse<Language>(rule["language"].ToString(), true);
            if (!rules.TryGetValue(language, out var compiled)) continue;
            var match = (YamlMappingNode)rule["match"];
            if (match.Children.ContainsKey("native_captures")) continue;
            string id = rule["id"].ToString();
            if (acceptRule != null && !acceptRule(id)) continue;
            var definition = new RuleDefinition(id, rule["kind"].ToString(), rule["capability"].ToString(),
                rule.Children.TryGetValue("confidence", out var confidence) ? confidence.ToString() : "high",
                int.Parse(rule["version"].ToString(), System.Globalization.CultureInfo.InvariantCulture),
                Values(rule, "cwe"), Values(rule, "tags"), includeSymbols && rule.Children.TryGetValue("symbols", out var symbols)
                    ? ((YamlSequenceNode)symbols).Cast<YamlMappingNode>().Select(sym => new RuleSymbol(sym["canonical"].ToString(),
                        sym.Children.TryGetValue("captures", out var operands) ? ((YamlMappingNode)operands).ToDictionary(p => p.Key.ToString(),
                            p => int.Parse(p.Value.ToString(), System.Globalization.CultureInfo.InvariantCulture)) : [])).ToArray() : []);
            foreach (YamlMappingNode spec in (YamlSequenceNode)match["any"])
            {
                string? selector = spec.Children.TryGetValue("selector", out var kind) ? kind.ToString() : null;
                var src = spec[selector == null ? "pattern" : "context"].ToString();
                try
                {
                    var pattern = new Pattern(language, src, selector);
                    var captures = new Dictionary<string, string>(StringComparer.Ordinal);
                    if (spec.Children.TryGetValue("captures", out var mapping))
                        foreach (var (key, value) in (YamlMappingNode)mapping)
                        {
                            var variable = value.ToString();
                            if (!pattern.Variables.ContainsKey(variable) && !pattern.Variables.ContainsKey("$$$" + variable))
                                throw new ArgumentException($"Undefined capture {variable}");
                            captures.Add(key.ToString(), variable);
                        }
                    compiled.Add(new(definition, pattern, captures));
                }
                catch (ArgumentException e) { throw new InvalidDataException($"{id} pattern '{src}': {e.Message}", e); }
            }
        }
        return rules.ToDictionary(pair => pair.Key, pair => new PatternSet<RulePattern>(pair.Value, r => r.Pattern));
    }
}
