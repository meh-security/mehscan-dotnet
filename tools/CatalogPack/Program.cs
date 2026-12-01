using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using YamlDotNet.RepresentationModel;

namespace Mehscan.CatalogBuild;

internal static class CatalogCompiler
{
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
        var legacyOrder = File.ReadLines(Path.Combine(rules, "legacy-rule-order.txt"))
            .Select((id, position) => (id, position)).ToDictionary(x => x.id, x => x.position, StringComparer.Ordinal);
        var definitions = new List<(string Source, string Id, JsonObject Rule)>();
        foreach (string file in Directory.GetFiles(Path.Combine(rules, "code"), "*.yml", SearchOption.AllDirectories))
        {
            string source = Path.GetRelativePath(rules, file).Replace('\\', '/');
            foreach (JsonObject rule in Rows(file).Cast<JsonObject>())
                definitions.Add((source, Required(rule, "id"), rule));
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
                if (match.ContainsKey("any") && match.ContainsKey("native_captures")) throw new InvalidDataException("conflicting matcher kinds");
                if (match["any"] is JsonArray alternatives) match["any"] = Expand(alternatives);
                else if (!match.ContainsKey("native_captures")) throw new InvalidDataException("missing matcher");
                var guide = new JsonObject();
                foreach (string key in new[] { "title", "provenance", "ai" })
                {
                    var field = rule[key] ?? throw new InvalidDataException($"missing {key}");
                    rule.Remove(key);
                    guide.Add(key, field);
                }
                guides.Add(id, guide);
                membership.Add(new JsonObject { ["id"] = id, ["language"] = language, ["source"] = source, ["cwe"] = rule["cwe"]?.DeepClone() });
                if (!languages.TryGetValue(language, out var rows)) languages.Add(language, rows = new());
                rows.Add(rule.DeepClone());
            }
            catch (Exception error) { throw new InvalidDataException($"{source}: {id}: {error.Message}", error); }
        }
        foreach (var (language, rows) in languages) Write($"rules/{language}.json", rows);
        Write("guidance.json", guides);
        Write("questions.json", Questions(questionFile));
        var relations = Rows(Path.Combine(rules, "relations", "security-paths.yml"));
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonObject relation in relations.Cast<JsonObject>())
            if (!ids.Add(Required(relation, "id"))) throw new InvalidDataException($"duplicate relation {relation["id"]}");
        Write("relations.json", relations);
        string revision = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(hashes.ToJsonString())));
        Write("manifest.json", new JsonObject { ["version"] = 1, ["revision"] = revision, ["rules"] = membership, ["sha256"] = hashes });
    }

    private static JsonArray Rows(string file)
    {
        try
        {
            using var reader = File.OpenText(file);
            var yaml = new YamlStream();
            yaml.Load(reader);
            return ConvertNode(yaml.Documents.Single().RootNode).AsArray();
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
            if (!spec.ContainsKey("calls")) { Add(spec.DeepClone().AsObject()); continue; }
            var calls = spec["calls"]!.AsObject();
            if (spec.Any(p => p.Key is not ("calls" or "captures")) ||
                calls.Any(p => p.Key is not ("receiver" or "methods" or "arguments")))
                throw new InvalidDataException("ambiguous calls specification");
            string receiver = Required(calls, "receiver");
            var methods = calls["methods"]!.AsArray();
            var arguments = calls["arguments"]!.AsArray();
            if (methods.Count == 0 || arguments.Count == 0) throw new InvalidDataException("empty calls specification");
            foreach (var method in methods)
            foreach (var args in arguments)
            {
                var expanded = new JsonObject { ["pattern"] = $"{receiver}.{method}{args}" };
                if (spec["captures"] is {} captures) expanded.Add("captures", captures.DeepClone());
                Add(expanded);
            }
        }
        return result;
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
