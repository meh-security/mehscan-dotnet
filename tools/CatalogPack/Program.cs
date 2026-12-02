using System.IO.Compression;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using YamlDotNet.RepresentationModel;

namespace Mehscan.CatalogBuild;

internal static class CatalogCompiler
{
    private const string SharedSourceSets = "shared/source-sets.yml";

    public static int Main(string[] args)
    {
        if (args.Length != 3)
        {
            Console.Error.WriteLine("Usage: CatalogPack RULES_DIRECTORY QUESTION_FILE OUTPUT_ZIP");
            return 2;
        }
        WritePack(args[0], args[1], args[2]);
        return 0;
    }

    internal static void WritePack(string rules, string questionFile, string output)
    {
        output = Path.GetFullPath(output);
        Directory.CreateDirectory(Path.GetDirectoryName(output)!);
        string temporary = output + "." + Guid.NewGuid().ToString("N");
        try
        {
            Build(Path.GetFullPath(rules), questionFile, temporary);
            File.Move(temporary, output, overwrite: true);
        }
        finally { File.Delete(temporary); }
    }

    private static void Build(string rules, string questionFile, string output)
    {
        using var archive = ZipFile.Open(output, ZipArchiveMode.Create);
        var hashes = new JsonObject();
        void Write(string path, JsonNode node)
        {
            var bytes = Encoding.UTF8.GetBytes(node.ToJsonString());
            var entry = archive.CreateEntry(path, CompressionLevel.Optimal);
            entry.LastWriteTime = new DateTimeOffset(1980, 1, 1, 0, 0, 0, TimeSpan.Zero);
            using var stream = entry.Open();
            stream.Write(bytes);
            if (path != "manifest.json") hashes.Add(path, Convert.ToHexStringLower(SHA256.HashData(bytes)));
        }

        var languages = new SortedDictionary<string, JsonArray>(StringComparer.Ordinal);
        var guides = new JsonObject();
        var membership = new JsonArray();
        var legacyOrder = ReadOrder(Path.Combine(rules, "legacy-rule-order.txt"));
        string[] files = Directory.GetFiles(rules, "*.yml", SearchOption.AllDirectories)
            .Select(file => Path.GetRelativePath(rules, file).Replace('\\', '/'))
            .Order(StringComparer.Ordinal).ToArray();
        var definitions = new List<(string Source, string Id, JsonObject Rule)>();
        foreach (string source in files)
        {
            if (source == SharedSourceSets || IsRelationFile(source)) continue;
            foreach (JsonObject rule in ReadYaml(Path.Combine(rules, source)).AsArray().Cast<JsonObject>())
            {
                try
                {
                    foreach (var row in ExpandVariants(rule))
                        definitions.Add((source, Required(row, "id"), row));
                }
                catch (Exception error) { throw new InvalidDataException($"{source}: {rule["id"]}: {error.Message}", error); }
            }
        }
        foreach (var (source, id, rule) in definitions.OrderBy(row => legacyOrder.GetValueOrDefault(row.Id, int.MaxValue))
            .ThenBy(row => row.Id, StringComparer.Ordinal))
        {
            try
            {
                if (guides.ContainsKey(id)) throw new InvalidDataException("duplicate rule ID");
                var language = Required(rule, "language");
                if (!Regex.IsMatch(language, "^[a-z][a-z0-9]*$")) throw new InvalidDataException("invalid language");
                var match = rule["match"]!.AsObject();
                if (match.ContainsKey("typed_call"))
                {
                    if (match.Count != 1) throw new InvalidDataException("conflicting matcher kinds");
                    if (language != "kotlin") throw new InvalidDataException("typed_call is supported by the Kotlin pass");
                    match["any"] = ExpandTypedCall(match["typed_call"]!.AsObject(), rule);
                }
                else if (match.ContainsKey("any") && match.ContainsKey("native_captures"))
                    throw new InvalidDataException("conflicting matcher kinds");
                else if (match["any"] is JsonArray alternatives) match["any"] = Expand(alternatives);
                else if (!match.ContainsKey("native_captures")) throw new InvalidDataException("missing matcher");
                if (rule.ContainsKey("evidence") && (Required(rule, "evidence") != "metadata" ||
                    language == "csharp" || !match.ContainsKey("any") || match.ContainsKey("typed_call")))
                    throw new InvalidDataException("evidence: metadata requires a plain non-C# pattern");
                if (language == "csharp" && match.ContainsKey("any"))
                {
                    string[] passes = Strings(rule, "csharp_passes");
                    var known = Enum.GetNames<CsharpPatternPass>();
                    if (passes.Distinct(StringComparer.Ordinal).Count() != passes.Length ||
                        passes.Any(pass => !known.Contains(pass, StringComparer.Ordinal)))
                        throw new InvalidDataException("invalid or duplicate C# pattern pass");
                }
                else if (rule.ContainsKey("csharp_passes"))
                    throw new InvalidDataException("csharp_passes requires a C# pattern");
                var guide = new JsonObject();
                foreach (string key in new[] { "title", "provenance", "ai" })
                {
                    var field = rule[key] ?? throw new InvalidDataException($"missing {key}");
                    rule.Remove(key);
                    guide.Add(key, field);
                }
                guides.Add(id, guide);
                membership.Add(new JsonObject
                {
                    ["id"] = id, ["language"] = language, ["source"] = source,
                    ["capability"] = Required(rule, "capability"), ["cwe"] = rule["cwe"]?.DeepClone()
                });
                if (!languages.TryGetValue(language, out var rows)) languages.Add(language, rows = new());
                rows.Add(rule.DeepClone());
            }
            catch (Exception error) { throw new InvalidDataException($"{source}: {id}: {error.Message}", error); }
        }
        foreach (var (language, rows) in languages) Write($"rules/{language}.json", rows);
        Write("guidance.json", guides);
        Write("questions.json", Questions(questionFile));
        var sharedSets = files.Contains(SharedSourceSets, StringComparer.Ordinal)
            ? ReadYaml(Path.Combine(rules, SharedSourceSets)).AsObject() : new JsonObject();
        foreach (var (name, _) in sharedSets) Strings(sharedSets, name);

        var relationOrder = ReadOrder(Path.Combine(rules, "legacy-relation-order.txt"));
        var relationSources = new JsonObject();
        var relations = new List<(string Id, JsonObject Row)>();
        foreach (string source in files.Where(IsRelationFile))
        foreach (var (id, row) in ReadRelations(Path.Combine(rules, source), sharedSets))
        {
            if (relationSources.ContainsKey(id) || guides.ContainsKey(id))
                throw new InvalidDataException($"{source}: {id}: duplicate catalog ID");
            relationSources.Add(id, source);
            relations.Add((id, row));
        }
        Write("relations.json", new JsonArray(relations.OrderBy(r => relationOrder.GetValueOrDefault(r.Id, int.MaxValue))
            .ThenBy(r => r.Id, StringComparer.Ordinal).Select(r => (JsonNode)r.Row.DeepClone()).ToArray()));
        string revision = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(hashes.ToJsonString())));
        Write("manifest.json", new JsonObject
        {
            ["version"] = 1, ["revision"] = revision, ["rules"] = membership,
            ["relation_sources"] = relationSources, ["sha256"] = hashes
        });
    }

    private static Dictionary<string, int> ReadOrder(string file) => File.ReadLines(file)
        .Select((id, position) => (id, position)).ToDictionary(x => x.id, x => x.position, StringComparer.Ordinal);

    private static bool IsRelationFile(string source) => Path.GetFileName(source) == "relations.yml";

    private static IEnumerable<JsonObject> ExpandVariants(JsonObject rule)
    {
        if (!rule.Remove("variants", out var variants)) { yield return rule; yield break; }
        if (variants is not JsonArray { Count: > 0 } list)
            throw new InvalidDataException("expected nonempty variants list");
        var languages = new HashSet<string>(StringComparer.Ordinal) { Required(rule, "language") };
        yield return rule;
        foreach (var node in list)
        {
            var variant = node!.AsObject();
            var id = Required(variant, "id");
            if (!languages.Add(Required(variant, "language")))
                throw new InvalidDataException($"{id}: duplicate variant language");
            var expanded = rule.DeepClone().AsObject();
            foreach (var (field, value) in variant)
            {
                if (field is not ("id" or "language" or "title" or "tags"))
                    throw new InvalidDataException($"{id}: unsupported variant field {field}");
                if (field == "title") Required(variant, field);
                if (field == "tags") Strings(variant, field);
                expanded[field] = value!.DeepClone();
            }
            yield return expanded;
        }
    }

    private static JsonNode ReadYaml(string file)
    {
        try
        {
            using var reader = File.OpenText(file);
            var yaml = new YamlStream();
            yaml.Load(reader);
            return ConvertNode(yaml.Documents.Single().RootNode);
        }
        catch (Exception error) { throw new InvalidDataException($"{file}: {error.Message}", error); }
    }

    // The legacy reader consumes scalar text, including numeric argument positions.
    private static JsonNode ConvertNode(YamlNode node) => node switch
    {
        YamlScalarNode scalar => JsonValue.Create(scalar.Value ?? ""),
        YamlSequenceNode sequence => new JsonArray(sequence.Select(ConvertNode).ToArray()),
        YamlMappingNode map => new JsonObject(map.Select(p =>
            KeyValuePair.Create<string, JsonNode?>(p.Key.ToString(), ConvertNode(p.Value)))),
        _ => throw new InvalidDataException($"unsupported YAML node {node.NodeType}")
    };

    private static string Required(JsonObject row, string field) =>
        row[field]?.GetValue<string>() is { Length: > 0 } value ? value : throw new InvalidDataException($"missing {field}");

    private static JsonArray ExpandTypedCall(JsonObject call, JsonObject rule)
    {
        if (call.Any(p => p.Key is not ("receiver" or "methods" or "captures" or "after_match")))
            throw new InvalidDataException("unknown typed_call field");
        string[] receivers = call["receiver"] is JsonArray ? Strings(call, "receiver") : [Required(call, "receiver")];
        if (receivers.Any(receiver => !Regex.IsMatch(receiver, @"\A[A-Za-z_]\w*(\.[A-Za-z_]\w*)+\z")))
            throw new InvalidDataException("typed_call receiver must be a qualified type");
        if (receivers.Distinct(StringComparer.Ordinal).Count() != receivers.Length)
            throw new InvalidDataException("duplicate typed_call receiver");
        if (call["methods"] is not JsonObject { Count: > 0 } methods)
            throw new InvalidDataException("typed_call requires methods");
        if (call["captures"] is not JsonObject { Count: > 0 } roles)
            throw new InvalidDataException("typed_call requires captures");

        var positions = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var (role, value) in roles)
        {
            if (!Regex.IsMatch(role, @"\A[a-z][a-z0-9_]*\z") || value is not JsonObject operand ||
                operand.Any(p => p.Key is not ("argument" or "reject_known_non_string")))
                throw new InvalidDataException($"invalid typed_call capture '{role}'");
            positions.Add(role, JvmArgumentNumber(Required(operand, "argument")));
            if (operand.ContainsKey("reject_known_non_string") &&
                Required(operand, "reject_known_non_string") is not ("true" or "false"))
                throw new InvalidDataException($"expected true or false for typed_call capture '{role}'");
        }

        if (call.ContainsKey("after_match") &&
            (Required(call, "after_match") != "jdbc_prepared_uses" || receivers is not ["java.sql.Connection"] ||
             Required(rule, "kind") != "sink" || Required(rule, "capability") != "database_query" ||
             !positions.TryGetValue("query", out int query) || query != 0 ||
             methods.Any(p => p.Key is not ("prepareStatement" or "prepareCall") ||
                 p.Value is JsonObject shape && shape.ContainsKey("trailing_lambda"))))
            throw new InvalidDataException("jdbc_prepared_uses requires a JDBC preparation sink with query at argument 0");

        var patterns = new JsonArray();
        foreach (var (method, shape) in methods)
        {
            if (!Regex.IsMatch(method, @"\A[A-Za-z_]\w*\z"))
                throw new InvalidDataException($"invalid typed_call method '{method}'");
            if (shape is JsonObject forms)
            {
                if (forms.Count == 0 || forms.Any(p => p.Key is not ("arguments" or "trailing_lambda")))
                    throw new InvalidDataException($"invalid typed_call shapes for method '{method}'");
                if (forms.ContainsKey("arguments")) AddPatterns(method, Strings(forms, "arguments"), "");
                if (forms.ContainsKey("trailing_lambda"))
                    AddPatterns(method, Strings(forms, "trailing_lambda"), " { $$$BODY }");
            }
            else AddPatterns(method, Strings(methods, method), "");
        }
        return patterns;

        void AddPatterns(string method, string[] counts, string suffix)
        {
            var arities = new HashSet<int>();
            foreach (string value in counts)
            {
                int arity = JvmArgumentNumber(value);
                if (!arities.Add(arity)) throw new InvalidDataException($"duplicate arity for typed_call method '{method}'");
                if (positions.Values.Any(position => position >= arity))
                    throw new InvalidDataException($"typed_call capture is outside the arguments of '{method}' with arity {arity}");
                var arguments = string.Join(", ", Enumerable.Range(0, arity).Select(i => $"$ARG{i}"));
                var captures = new JsonObject();
                foreach (var (role, position) in positions) captures.Add(role, $"ARG{position}");
                patterns.Add(new JsonObject { ["pattern"] = $"$RECEIVER.{method}({arguments}){suffix}", ["captures"] = captures });
            }
        }
    }

    private static int JvmArgumentNumber(string value) =>
        int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int number) && number <= 255
            ? number : throw new InvalidDataException($"invalid JVM argument index or arity '{value}'");

    private static JsonArray Expand(JsonArray alternatives)
    {
        var result = new JsonArray();
        void Add(JsonObject spec)
        {
            string pattern = Required(spec, spec.ContainsKey("selector") ? "context" : "pattern");
            if (spec["captures"] is JsonObject captures)
                foreach (var (_, variable) in captures)
                    if (!Regex.IsMatch(pattern, @"\$" + Regex.Escape(variable!.GetValue<string>()) + @"(?!\w)"))
                        throw new InvalidDataException($"undefined capture {variable} in '{pattern}'");
            result.Add(spec);
        }
        foreach (var node in alternatives)
        {
            var spec = node!.AsObject();
            bool calls = spec.ContainsKey("calls");
            if (!calls && !spec.ContainsKey("patterns")) { Add(spec.DeepClone().AsObject()); continue; }
            string field = calls ? "calls" : "patterns";
            if (spec.Any(p => p.Key != field && p.Key is not ("captures" or "selector" or "context")))
                throw new InvalidDataException($"ambiguous {field} specification");
            string? wrapper = spec.ContainsKey("context") ? Required(spec, "context") : null;
            if (spec.ContainsKey("selector") != (wrapper != null) || wrapper != null &&
                (wrapper.IndexOf("{pattern}", StringComparison.Ordinal) < 0 ||
                 wrapper.IndexOf("{pattern}", StringComparison.Ordinal) != wrapper.LastIndexOf("{pattern}", StringComparison.Ordinal)))
                throw new InvalidDataException("grouped selector requires a context with exactly one {pattern} slot");
            foreach (var pattern in calls ? CallPatterns(spec["calls"]!.AsObject()) : Strings(spec, "patterns"))
            {
                var expanded = new JsonObject { ["pattern"] = pattern };
                if (wrapper != null)
                {
                    expanded["context"] = wrapper.Replace("{pattern}", pattern, StringComparison.Ordinal);
                    expanded["selector"] = Required(spec, "selector");
                }
                if (spec["captures"] is {} captures) expanded.Add("captures", captures.DeepClone());
                Add(expanded);
            }
        }
        return result;
    }

    private static string[] Strings(JsonObject row, string field)
    {
        if (row[field] is not JsonArray { Count: > 0 } values)
            throw new InvalidDataException($"expected nonempty list for {field}");
        return values.Select(v => v is JsonValue item && item.TryGetValue<string>(out var text) && text.Length > 0
            ? text : throw new InvalidDataException($"empty or invalid entry in {field}")).ToArray();
    }

    private static IEnumerable<string> CallPatterns(JsonObject calls)
    {
        if (calls.Any(p => p.Key is not ("receiver" or "methods" or "arguments")))
            throw new InvalidDataException("ambiguous calls specification");
        string receiver = Required(calls, "receiver");
        var methods = Strings(calls, "methods");
        var arguments = Strings(calls, "arguments");
        foreach (string method in methods)
        foreach (string args in arguments)
            yield return $"{receiver}.{method}{args}";
    }

    private static IEnumerable<(string Id, JsonObject Row)> ReadRelations(string file, JsonObject sharedSets)
    {
        var document = ReadYaml(file);
        var groups = new JsonObject();
        string? defaultStrategy = null;
        JsonArray rows;
        if (document is JsonObject catalog)
        {
            if (catalog.Any(p => p.Key is not ("source_sets" or "default_strategy" or "relations")))
                throw new InvalidDataException($"{file}: unknown relationship catalog field");
            if (catalog.ContainsKey("source_sets")) groups = catalog["source_sets"]!.AsObject();
            foreach (var (name, _) in groups)
            {
                if (sharedSets.ContainsKey(name))
                    throw new InvalidDataException($"{file}: source set '{name}' duplicates a shared source set");
                Strings(groups, name);
            }
            if (catalog.ContainsKey("default_strategy")) defaultStrategy = Required(catalog, "default_strategy");
            rows = catalog["relations"] as JsonArray ?? throw new InvalidDataException($"{file}: expected relations list");
        }
        else rows = document.AsArray();

        foreach (JsonObject relation in rows.Cast<JsonObject>())
        {
            string id = Required(relation, "id");
            try
            {
                var source = relation["source"]!.AsObject();
                if (source.Count != 1) throw new InvalidDataException("expected one source capability, capabilities list or set");
                if (source.ContainsKey("set"))
                {
                    string name = Required(source, "set");
                    var set = groups[name] ?? sharedSets[name] ?? throw new InvalidDataException($"unknown source set {name}");
                    relation["source"] = new JsonObject { ["capabilities"] = set.DeepClone() };
                }
                else if (source.ContainsKey("capability")) Required(source, "capability");
                else Strings(source, "capabilities");
                var sink = relation["sink"]!.AsObject();
                Required(sink, "capability");
                Strings(sink, "input_roles");
                if (relation.ContainsKey("protection"))
                {
                    var guard = relation["protection"]!.AsObject();
                    Required(guard, "capability");
                    Required(guard, "application");
                    Required(guard, "relation_role");
                    Strings(guard, "value_roles");
                }
                if (!relation.ContainsKey("strategy") && defaultStrategy != null) relation["strategy"] = defaultStrategy;
                Required(relation, "strategy");
            }
            catch (Exception error) { throw new InvalidDataException($"{file}: {id}: {error.Message}", error); }
            yield return (id, relation);
        }
    }

    private static JsonObject Questions(string file)
    {
        var questions = JsonNode.Parse(File.ReadAllText(file))!.AsObject();
        var definitions = questions["definitions"]?.AsObject() ?? new JsonObject();
        var controls = questions["controls"]!.AsObject();
        foreach (var (capability, value) in controls.ToArray())
            if (value is JsonObject reference)
            {
                string key = Required(reference, "ref");
                if (reference.Count != 1 || definitions[key] is not JsonValue text)
                    throw new InvalidDataException($"{file}: {capability}: invalid question reference '{key}'");
                controls[capability] = text.GetValue<string>();
            }
        questions.Remove("definitions");
        return questions;
    }
}
