using AstGrep;
using YamlDotNet.RepresentationModel;

namespace Mehscan;

internal sealed record RuleSymbol(string Canonical, Dictionary<string, int> Captures);
internal sealed record RuleDefinition(string Id, string Kind, string Capability, string Confidence, int Version, string[] Cwe, string[] Tags, RuleSymbol[] Symbols);
internal sealed record RulePattern(RuleDefinition Definition, Pattern Pattern, Dictionary<string, string> Captures);

internal sealed record RuleGuidance(string Title, string Note, string[] Investigate, string[] Verify, string[] Exclude);

internal static class RuleCatalog
{
    private sealed record CatalogFile(string Name, Lazy<YamlMappingNode[]> Rules);

    // The compiler, coverage and review guides read the same bundled rules.
    // Cache each file independently so a filtered scan can still skip catalogs.
    private static readonly Lazy<CatalogFile[]> CatalogFiles = new(() => typeof(RuleCatalog).Assembly.GetManifestResourceNames()
        .Where(name => name.StartsWith("rules/", StringComparison.Ordinal)).Order(StringComparer.Ordinal)
        .Select(name => new CatalogFile(name, new(() => LoadRules(name)))).ToArray());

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
    internal sealed record Relation(string Sink, string[] Sources, string[] Inputs, string[] Cwes, string? Protection);
    internal static readonly Lazy<ILookup<string, Relation>> Relations = new(() =>
    {
        using var stream = typeof(RuleCatalog).Assembly.GetManifestResourceStream("security-paths.yml")!;
        using var reader = new StreamReader(stream);
        var yaml = new YamlStream();
        yaml.Load(reader);
        var relations = ((YamlSequenceNode)yaml.Documents.Single().RootNode).Cast<YamlMappingNode>().Select(row =>
        {
            var source = (YamlMappingNode)row["source"];
            var sink = (YamlMappingNode)row["sink"];
            var sources = source.Children.TryGetValue("capability", out var single) ? [single.ToString()] : Values(source, "capabilities");
            string? protection = row.Children.TryGetValue("protection", out var guard) ? guard["capability"].ToString() : null;
            return new Relation(sink["capability"].ToString(), sources, Values(sink, "input_roles"), Values(row, "cwe_candidates"), protection);
        });
        return relations.ToLookup(relation => relation.Sink, StringComparer.Ordinal);
    });

    internal static readonly Lazy<Dictionary<string, HashSet<string>>> RelationSources = new(() =>
        Relations.Value.ToDictionary(g => g.Key, g => g.SelectMany(r => r.Sources).ToHashSet(StringComparer.Ordinal), StringComparer.Ordinal));

    private static IEnumerable<YamlMappingNode> ReadRules(Func<string, bool>? acceptCatalog, ScanProfile? profile = null)
    {
        foreach (var catalog in CatalogFiles.Value)
        {
            if (acceptCatalog != null && !acceptCatalog(catalog.Name)) continue;
            YamlMappingNode[] rules;
            using (profile?.Measure("catalog_loading")) rules = catalog.Rules.Value;
            foreach (var rule in rules) yield return rule;
        }
    }

    private static YamlMappingNode[] LoadRules(string name)
    {
        using var stream = typeof(RuleCatalog).Assembly.GetManifestResourceStream(name)!;
        using var reader = new StreamReader(stream);
        var yaml = new YamlStream();
        yaml.Load(reader);
        return ((YamlSequenceNode)yaml.Documents.Single().RootNode).Cast<YamlMappingNode>().ToArray();
    }

    public static IEnumerable<RuleDefinition> Definitions(Language language, Func<string, bool> acceptRule) =>
        ReadRules(null).Where(rule => Enum.Parse<Language>(rule["language"].ToString(), true) == language && acceptRule(rule["id"].ToString()))
            .Select(rule => ReadDefinition(rule, includeSymbols: true));

    private static RuleDefinition ReadDefinition(YamlMappingNode rule, bool includeSymbols) =>
        new(rule["id"].ToString(), rule["kind"].ToString(), rule["capability"].ToString(),
            rule.Children.TryGetValue("confidence", out var confidence) ? confidence.ToString() : "high",
            int.Parse(rule["version"].ToString(), System.Globalization.CultureInfo.InvariantCulture),
            Values(rule, "cwe"), Values(rule, "tags"), includeSymbols && rule.Children.TryGetValue("symbols", out var symbols)
                ? ((YamlSequenceNode)symbols).Cast<YamlMappingNode>().Select(sym => new RuleSymbol(sym["canonical"].ToString(),
                    sym.Children.TryGetValue("captures", out var operands) ? ((YamlMappingNode)operands).ToDictionary(p => p.Key.ToString(),
                        p => int.Parse(p.Value.ToString(), System.Globalization.CultureInfo.InvariantCulture)) : [])).ToArray() : []);

    public static Dictionary<Language, PatternSet<RulePattern>> Compile(HashSet<Language> requested, Func<string, bool>? acceptCatalog = null, Func<string, bool>? acceptRule = null, bool includeSymbols = false, ScanProfile? profile = null)
    {
        var rules = requested.ToDictionary(language => language, _ => new List<RulePattern>());
        if (requested.Count == 0) return [];
        foreach (var rule in ReadRules(acceptCatalog, profile))
        {
            var language = Enum.Parse<Language>(rule["language"].ToString(), true);
            if (!rules.TryGetValue(language, out var compiled)) continue;
            var match = (YamlMappingNode)rule["match"];
            if (match.Children.ContainsKey("native_captures")) continue;
            string id = rule["id"].ToString();
            if (acceptRule != null && !acceptRule(id)) continue;
            var definition = ReadDefinition(rule, includeSymbols);
            foreach (YamlMappingNode spec in (YamlSequenceNode)match["any"])
            {
                string? selector = spec.Children.TryGetValue("selector", out var kind) ? kind.ToString() : null;
                var src = spec[selector == null ? "pattern" : "context"].ToString();
                try
                {
                    Pattern pattern;
                    using (profile?.Measure("pattern_compilation")) pattern = new(language, src, selector);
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
