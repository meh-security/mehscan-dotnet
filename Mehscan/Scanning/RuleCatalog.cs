using AstGrep;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal sealed record RuleSymbol(string Canonical, Dictionary<string, int> Captures);
internal sealed record RuleDefinition(string Id, string Kind, string Capability, string Confidence, int Version, string[] Cwe, string[] Tags, RuleSymbol[] Symbols);
internal sealed record RulePattern(RuleDefinition Definition, Pattern Pattern, Dictionary<string, string> Captures);

internal sealed record RuleGuidance(string Title, string Note, string[] Investigate, string[] Verify, string[] Exclude);

internal static class RuleCatalog
{
    private static readonly Lazy<Dictionary<Language, Lazy<JsonElement>>> Shards = new(() =>
        CatalogPack.Bundled.Members.EnumerateArray().Select(row => Text(row, "language")).Distinct(StringComparer.Ordinal)
            .ToDictionary(name => Enum.Parse<Language>(name, true),
                name => new Lazy<JsonElement>(() => CatalogPack.Bundled.Read($"rules/{name}.json"))));

    private static string Text(JsonElement row, string field) => row.GetProperty(field).GetString()!;
    private static string[] Values(JsonElement row, string field) =>
        row.TryGetProperty(field, out var list) && list.ValueKind != JsonValueKind.Null
            ? list.EnumerateArray().Select(item => item.GetString()!).ToArray() : [];

    private static readonly Lazy<JsonElement> Guidance = new(() => CatalogPack.Bundled.Read("guidance.json"));
    private static readonly Lazy<JsonElement> RelationRows = new(() => CatalogPack.Bundled.Read("relations.json"));
    internal static readonly Lazy<Dictionary<string, (Language Language, string[] Cwes, string[] Guidance)>> Metadata = new(() =>
        CatalogPack.Bundled.Members.EnumerateArray().ToDictionary(row => Text(row, "id"), row =>
            (Enum.Parse<Language>(Text(row, "language"), true), Values(row, "cwe"),
             Values(Guidance.Value.GetProperty(Text(row, "id")).GetProperty("ai"), "investigate")), StringComparer.Ordinal));

    internal static readonly Lazy<Dictionary<string, RuleGuidance>> ReviewGuides = new(() =>
        Guidance.Value.EnumerateObject().ToDictionary(property => property.Name, property =>
        {
            var guide = property.Value;
            var ai = guide.GetProperty("ai");
            return new RuleGuidance(Text(guide, "title"), Text(guide.GetProperty("provenance"), "note"),
                Values(ai, "investigate"), Values(ai, "verify"), Values(ai, "exclude"));
        }, StringComparer.Ordinal));

    internal static JsonObject Explain(string id)
    {
        var pack = CatalogPack.Bundled;
        var relations = RelationRows.Value;
        foreach (var relation in relations.EnumerateArray())
            if (Text(relation, "id") == id)
                return new JsonObject
                {
                    ["source"] = "rules/relations/security-paths.yml",
                    ["relation"] = JsonNode.Parse(relation.GetRawText())
                };

        foreach (var member in pack.Members.EnumerateArray())
        {
            if (Text(member, "id") != id) continue;
            var language = Enum.Parse<Language>(Text(member, "language"), true);
            var rule = ReadRules(language).Single(row => Text(row, "id") == id);
            var capability = Text(rule, "capability");
            var links = new JsonArray();
            foreach (var relation in relations.EnumerateArray())
            foreach (string role in new[] { "source", "sink", "protection" })
            {
                if (!relation.TryGetProperty(role, out var spec)) continue;
                if (RelationCapabilities(spec).Contains(capability, StringComparer.Ordinal))
                    links.Add((JsonNode)new JsonObject { ["id"] = Text(relation, "id"), ["role"] = role });
            }
            return new JsonObject
            {
                ["source"] = "rules/" + Text(member, "source"),
                ["registered_language_pass"] = LanguageScan.RegisteredPass(language),
                ["rule"] = JsonNode.Parse(rule.GetRawText()),
                ["guidance"] = JsonNode.Parse(Guidance.Value.GetProperty(id).GetRawText()),
                ["relations_by_capability"] = links
            };
        }
        throw new ArgumentException($"Unknown rule or relationship ID '{id}'");
    }

    internal sealed record Relation(string Sink, string[] Sources, string[] Inputs, string[] Cwes, string? Protection);
    internal static readonly Lazy<ILookup<string, Relation>> Relations = new(() =>
        RelationRows.Value.EnumerateArray().Select(row =>
        {
            var sink = row.GetProperty("sink");
            var sources = RelationCapabilities(row.GetProperty("source")).ToArray();
            string? protection = row.TryGetProperty("protection", out var guard) ? Text(guard, "capability") : null;
            return new Relation(Text(sink, "capability"), sources, Values(sink, "input_roles"), Values(row, "cwe_candidates"), protection);
        }).ToLookup(relation => relation.Sink, StringComparer.Ordinal));

    internal static readonly Lazy<Dictionary<string, HashSet<string>>> RelationSources = new(() =>
        Relations.Value.ToDictionary(g => g.Key, g => g.SelectMany(r => r.Sources).ToHashSet(StringComparer.Ordinal), StringComparer.Ordinal));

    private static IEnumerable<string> RelationCapabilities(JsonElement role)
    {
        if (role.TryGetProperty("capability", out var single)) yield return single.GetString()!;
        foreach (string capability in Values(role, "capabilities")) yield return capability;
    }

    private static IEnumerable<JsonElement> ReadRules(Language language, ScanProfile? profile = null)
    {
        JsonElement rows;
        using (profile?.Measure("catalog_loading"))
        {
            if (!Shards.Value.TryGetValue(language, out var shard)) yield break;
            rows = shard.Value;
        }
        foreach (var row in rows.EnumerateArray()) yield return row;
    }

    public static IEnumerable<RuleDefinition> Definitions(Language language, Func<string, bool> acceptRule) =>
        ReadRules(language).Where(rule => acceptRule(Text(rule, "id"))).Select(rule => ReadDefinition(rule, includeSymbols: true));

    private static RuleDefinition ReadDefinition(JsonElement rule, bool includeSymbols) =>
        new(Text(rule, "id"), Text(rule, "kind"), Text(rule, "capability"),
            rule.TryGetProperty("confidence", out var confidence) ? confidence.GetString()! : "high",
            int.Parse(Text(rule, "version"), System.Globalization.CultureInfo.InvariantCulture),
            Values(rule, "cwe"), Values(rule, "tags"), includeSymbols && rule.TryGetProperty("symbols", out var symbols)
                ? symbols.EnumerateArray().Select(sym => new RuleSymbol(Text(sym, "canonical"),
                    sym.TryGetProperty("captures", out var operands) ? operands.EnumerateObject().ToDictionary(p => p.Name,
                        p => int.Parse(p.Value.GetString()!, System.Globalization.CultureInfo.InvariantCulture)) : [])).ToArray() : []);

    public static Dictionary<Language, PatternSet<RulePattern>> Compile(HashSet<Language> requested, Func<string, bool>? acceptRule = null, bool includeSymbols = false, ScanProfile? profile = null)
    {
        var rules = requested.ToDictionary(language => language, _ => new List<RulePattern>());
        foreach (var (language, compiled) in rules)
        foreach (var rule in ReadRules(language, profile))
        {
            var match = rule.GetProperty("match");
            if (match.TryGetProperty("native_captures", out _)) continue;
            string id = Text(rule, "id");
            if (acceptRule != null && !acceptRule(id)) continue;
            var definition = ReadDefinition(rule, includeSymbols);
            foreach (var spec in match.GetProperty("any").EnumerateArray())
            {
                string? selector = spec.TryGetProperty("selector", out var kind) ? kind.GetString() : null;
                var src = Text(spec, selector == null ? "pattern" : "context");
                try
                {
                    Pattern pattern;
                    using (profile?.Measure("pattern_compilation")) pattern = new(language, src, selector);
                    var captures = new Dictionary<string, string>(StringComparer.Ordinal);
                    if (spec.TryGetProperty("captures", out var mapping))
                        foreach (var property in mapping.EnumerateObject())
                        {
                            var variable = property.Value.GetString()!;
                            if (!pattern.Variables.ContainsKey(variable) && !pattern.Variables.ContainsKey("$$$" + variable))
                                throw new ArgumentException($"Undefined capture {variable}");
                            captures.Add(property.Name, variable);
                        }
                    compiled.Add(new(definition, pattern, captures));
                }
                catch (ArgumentException e) { throw new InvalidDataException($"{id} pattern '{src}': {e.Message}", e); }
            }
        }
        return rules.ToDictionary(pair => pair.Key, pair => new PatternSet<RulePattern>(pair.Value, r => r.Pattern));
    }
}
