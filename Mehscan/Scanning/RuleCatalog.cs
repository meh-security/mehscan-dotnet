using AstGrep;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal sealed record RuleSymbol(string Canonical, Dictionary<string, int> Captures);
internal sealed record TypedCall(string[] ReceiverTypes, Dictionary<string, bool> RejectKnownNonString, string? AfterMatch);
internal sealed record RuleDefinition(string Id, string Kind, string Capability, string Confidence, int Version, string[] Cwe,
    string[] Tags, RuleSymbol[] Symbols, TypedCall? TypedCall = null);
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

    internal static JsonObject List(string? cwe, string? language, string? capability)
    {
        var pack = CatalogPack.Bundled;
        var rules = new JsonArray();
        bool includeCsharp = language == null || string.Equals(language, "csharp", StringComparison.OrdinalIgnoreCase);
        var authoredCsharp = new HashSet<string>(StringComparer.Ordinal);
        foreach (var member in pack.Members.EnumerateArray())
        {
            string ruleLanguage = Text(member, "language");
            if (language != null && !string.Equals(language, ruleLanguage, StringComparison.OrdinalIgnoreCase)) continue;
            if (cwe != null && !Values(member, "cwe").Contains(cwe, StringComparer.OrdinalIgnoreCase)) continue;
            string ruleCapability = Text(member, "capability");
            if (capability != null && !string.Equals(capability, ruleCapability, StringComparison.OrdinalIgnoreCase)) continue;
            string id = Text(member, "id");
            if (ruleLanguage == "csharp") authoredCsharp.Add(id);
            rules.Add((JsonNode)new JsonObject
            {
                ["id"] = id,
                ["source"] = "rules/" + Text(member, "source"),
                ["language"] = ruleLanguage,
                ["capability"] = ruleCapability
            });
        }
        if (includeCsharp && cwe == null && capability == null)
            foreach (var (id, source) in CsharpScanner.DetectorSources)
            {
                if (authoredCsharp.Contains(id)) continue;
                rules.Add((JsonNode)new JsonObject
                {
                    ["id"] = id, ["source"] = source, ["language"] = "csharp", ["kind"] = "procedural"
                });
            }

        var relationships = new JsonArray();
        if (language == null)
        {
            foreach (var relation in RelationRows.Value.EnumerateArray())
            {
                if (cwe != null && !Values(relation, "cwe_candidates").Contains(cwe, StringComparer.OrdinalIgnoreCase)) continue;
                if (capability != null && !RelationRoles.Any(role => relation.TryGetProperty(role, out var spec)
                    && RelationCapabilities(spec).Contains(capability, StringComparer.OrdinalIgnoreCase))) continue;
                string id = Text(relation, "id");
                relationships.Add((JsonNode)new JsonObject
                {
                    ["id"] = id,
                    ["source"] = pack.RelationSource(id),
                    ["sink_capability"] = Text(relation.GetProperty("sink"), "capability")
                });
            }
        }
        if (includeCsharp && cwe == null && capability == null)
            relationships.Add((JsonNode)CsharpRelationship());

        return new JsonObject { ["rules"] = rules, ["relationships"] = relationships };
    }

    private static readonly string[] RelationRoles = ["source", "sink", "protection"];

    internal static JsonObject Explain(string id)
    {
        if (id == CsharpDocument.InputFlowId) return CsharpRelationship();
        var pack = CatalogPack.Bundled;
        var relations = RelationRows.Value;
        foreach (var relation in relations.EnumerateArray())
            if (Text(relation, "id") == id)
                return new JsonObject
                {
                    ["source"] = pack.RelationSource(id),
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
            foreach (string role in RelationRoles)
            {
                if (!relation.TryGetProperty(role, out var spec)) continue;
                if (RelationCapabilities(spec).Contains(capability, StringComparer.Ordinal))
                    links.Add((JsonNode)new JsonObject { ["id"] = Text(relation, "id"), ["role"] = role });
            }
            var result = new JsonObject
            {
                ["source"] = "rules/" + Text(member, "source"),
                ["registered_language_pass"] = LanguageScan.RegisteredPass(language),
                ["rule"] = JsonNode.Parse(rule.GetRawText()),
                ["guidance"] = JsonNode.Parse(Guidance.Value.GetProperty(id).GetRawText()),
                ["relations_by_capability"] = links
            };
            if (language == Language.Csharp)
                result["detector"] = DescribeCsharpDetector(id, Values(rule, "csharp_passes"));
            else if (rule.GetProperty("match").TryGetProperty("typed_call", out var call))
            {
                var detector = new JsonObject { ["kind"] = "typed_call", ["consumer"] = nameof(KotlinScanner) };
                if (call.TryGetProperty("after_match", out var afterMatch))
                    detector["after_match"] = afterMatch.GetString();
                result["detector"] = detector;
                var applicable = new JsonArray();
                if (Text(rule, "kind") == "sink" &&
                    KotlinDocument.RelationshipInputRole(capability, id) is {} input &&
                    call.GetProperty("captures").TryGetProperty(input, out _))
                {
                    foreach (var relation in relations.EnumerateArray())
                    {
                        var sink = relation.GetProperty("sink");
                        if (Text(sink, "capability") != capability || !Values(sink, "input_roles").Contains(input)) continue;
                        string relationId = Text(relation, "id");
                        applicable.Add((JsonNode)new JsonObject
                        {
                            ["id"] = relationId,
                            ["source"] = pack.RelationSource(relationId),
                            ["input_role"] = input,
                            ["path_consumer"] = nameof(KotlinScanner)
                        });
                    }
                }
                result["applicable_sink_relationships"] = applicable;
            }
            return result;
        }
        if (CsharpScanner.DetectorSources.TryGetValue(id, out var source))
            return new JsonObject
            {
                ["source"] = source, ["registered_language_pass"] = nameof(CsharpScanner),
                ["rule"] = new JsonObject { ["id"] = id, ["language"] = "csharp" },
                ["detector"] = DescribeCsharpDetector(id, [])
            };
        throw new ArgumentException($"Unknown rule or relationship ID '{id}'");
    }

    private static JsonObject DescribeCsharpDetector(string id, string[] passes)
    {
        if (passes.Length > 0)
        {
            var bindings = new JsonArray();
            foreach (string pass in passes)
                bindings.Add((JsonNode)new JsonObject
                {
                    ["pass"] = pass, ["source"] = CsharpScanner.PatternSource(pass)
                });
            return new() { ["kind"] = "pattern", ["consumer"] = nameof(CsharpScanner), ["passes"] = bindings };
        }
        return CsharpScanner.DetectorSources.TryGetValue(id, out var source)
            ? new() { ["kind"] = "procedural", ["consumer"] = nameof(CsharpScanner), ["source"] = source }
            : new() { ["kind"] = "catalog_only" };
    }

    private static JsonObject CsharpRelationship() => new()
    {
        ["id"] = CsharpDocument.InputFlowId,
        ["kind"] = "procedural",
        ["source"] = CsharpDocument.InputFlowSource,
        ["path_consumer"] = nameof(CsharpScanner),
        ["engine"] = CsharpDocument.InputFlowEngine
    };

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
                        p => int.Parse(p.Value.GetString()!, System.Globalization.CultureInfo.InvariantCulture)) : [])).ToArray() : [],
            ReadTypedCall(rule.GetProperty("match")));

    private static TypedCall? ReadTypedCall(JsonElement match)
    {
        if (!match.TryGetProperty("typed_call", out var call)) return null;
        var operands = call.GetProperty("captures").EnumerateObject().ToDictionary(role => role.Name,
            role => role.Value.TryGetProperty("reject_known_non_string", out var flag) && flag.GetString() == "true",
            StringComparer.Ordinal);
        string[] receivers = call.GetProperty("receiver").ValueKind == JsonValueKind.Array
            ? Values(call, "receiver") : [Text(call, "receiver")];
        return new(receivers, operands,
            call.TryGetProperty("after_match", out var afterMatch) ? afterMatch.GetString() : null);
    }

    public static Dictionary<Language, PatternSet<RulePattern>> Compile(HashSet<Language> requested, Func<string, bool>? acceptRule = null, bool includeSymbols = false, ScanProfile? profile = null)
        => requested.ToDictionary(language => language,
            language => CompilePatterns(language, ReadRules(language, profile), acceptRule, includeSymbols, profile));

    internal static PatternSet<RulePattern> CompileCsharp(CsharpPatternPass pass, bool includeSymbols = false)
    {
        string name = pass.ToString();
        var rules = ReadRules(Language.Csharp).Where(rule => Values(rule, "csharp_passes").Contains(name, StringComparer.Ordinal));
        return CompilePatterns(Language.Csharp, rules, null, includeSymbols, null);
    }

    internal static IEnumerable<string> CsharpPatternIds() => ReadRules(Language.Csharp)
        .Where(rule => rule.TryGetProperty("csharp_passes", out _)).Select(rule => Text(rule, "id"));

    private static PatternSet<RulePattern> CompilePatterns(Language language, IEnumerable<JsonElement> rows,
        Func<string, bool>? acceptRule, bool includeSymbols, ScanProfile? profile)
    {
        var compiled = new List<RulePattern>();
        foreach (var rule in rows)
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
        return new PatternSet<RulePattern>(compiled, r => r.Pattern);
    }
}
