using AstGrep;
using System.Reflection;
using YamlDotNet.RepresentationModel;

namespace Mehscan;

internal sealed record RulePattern(string Id, Pattern Pattern, Dictionary<string, string> Captures);

internal static class RuleCatalog
{
    public static Dictionary<Language, List<RulePattern>> Compile(HashSet<Language> requested)
    {
        var rules = requested.ToDictionary(language => language, _ => new List<RulePattern>());
        if (requested.Count == 0) return rules;
        Assembly assembly = typeof(RuleCatalog).Assembly;
        foreach (string name in assembly.GetManifestResourceNames().Where(n => n.StartsWith("rules/", StringComparison.Ordinal)).Order(StringComparer.Ordinal))
        {
            using var stream = assembly.GetManifestResourceStream(name)!;
            using var reader = new StreamReader(stream);
            var yaml = new YamlStream();
            yaml.Load(reader);
            foreach (YamlMappingNode rule in (YamlSequenceNode)yaml.Documents.Single().RootNode)
            {
                var language = Enum.Parse<Language>(rule["language"].ToString(), true);
                if (!rules.TryGetValue(language, out var compiled)) continue;
                var match = (YamlMappingNode)rule["match"];
                if (match.Children.ContainsKey("native_captures")) continue;
                string id = rule["id"].ToString();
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
                        compiled.Add(new(id, pattern, captures));
                    }
                    catch (ArgumentException e) { throw new InvalidDataException($"{id} pattern '{src}': {e.Message}", e); }
                }
            }
        }
        return rules;
    }
}
