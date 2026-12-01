using System.Text;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace Mehscan;

internal static class KotlinKtorConfiguration
{
    internal sealed record Module(string Project, string Name, Location Declaration);
    private static readonly string[] JvmSourceSets = ["main", "jvmMain"];
    private static class HoconLexer
    {
        internal static readonly Regex Token = new("""//[^\r\n]*|\#[^\r\n]*|"(?:[^"\\\r\n]|\\.)*"|\$\{[^}\r\n]*\}|[\w.\-]+|[^\s]""",
            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    }

    internal static IEnumerable<Module> Read(IEnumerable<SourceFile> files)
    {
        foreach (var file in files)
        {
            string name = Path.GetFileName(file.Relative);
            if (name is not ("application.conf" or "application.yaml" or "application.yml") ||
                Project(file.Relative, "resources") is not {} project ||
                Repository.IsNonproduction(file.Relative)) continue;
            var entries = Read(file, name == "application.conf");
            foreach (var entry in entries)
                yield return new(project, entry.Text, entry.Location);
        }
    }

    internal static string? Project(string relative, string folder)
    {
        foreach (string sourceSet in JvmSourceSets)
        {
            string marker = "src/" + sourceSet + "/" + folder + "/";
            if (relative.StartsWith(marker, StringComparison.Ordinal)) return "";
            int at = relative.IndexOf("/" + marker, StringComparison.Ordinal);
            if (at >= 0) return relative[..at];
        }
        return relative.Contains('/') ? null : "";
    }

    private static SourceMatch[] Read(SourceFile file, bool hocon)
    {
        try
        {
            if (new FileInfo(file.FullPath).Length > 64 * 1024) return [];
            var source = new SourceText(file);
            string text = Encoding.UTF8.GetString(source.Bytes);
            return (hocon ? HoconModules(text) : YamlModules(text)).Where(p => ModuleName(p.Name))
                .Select(p => new SourceMatch(p.Name, source.Locate(Encoding.UTF8.GetByteCount(text.AsSpan(0, p.Start)),
                    Encoding.UTF8.GetByteCount(text.AsSpan(0, p.End))))).ToArray();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or YamlException)
        {
            return [];
        }
    }

    private static bool ModuleName(string value) => value.Split('.') is { Length: >= 2 } parts &&
        parts.All(p => p.Length > 0 && (char.IsAsciiLetter(p[0]) || p[0] == '_') &&
            p.All(c => char.IsAsciiLetterOrDigit(c) || c == '_'));

    private static (string Name, int Start, int End)[] YamlModules(string text)
    {
        var yaml = new YamlStream();
        using var reader = new StringReader(text);
        yaml.Load(reader);
        if (yaml.Documents.Count != 1 || Item(Item(Item(yaml.Documents[0].RootNode, "ktor"), "application"), "modules") is not YamlSequenceNode values ||
            values.Children.Count > 32 || values.Children.Any(n => n is not YamlScalarNode)) return [];
        return values.Children.Cast<YamlScalarNode>().Select(n => (n.Value ?? "", (int)n.Start.Index, (int)n.End.Index)).ToArray();

        static YamlNode? Item(YamlNode? node, string key) =>
            node is YamlMappingNode map && map.Children.TryGetValue(new YamlScalarNode(key), out var value) ? value : null;
    }

    private static (string Name, int Start, int End)[] HoconModules(string text)
    {
        var tokens = HoconLexer.Token.Matches(text).Cast<Match>().Where(m => m.Value[0] != '#' && !m.Value.StartsWith("//", StringComparison.Ordinal)).ToArray();
        if (tokens.Length >= 2 && tokens[0].Value == "{" && tokens[^1].Value == "}") tokens = tokens[1..^1];
        var objects = new Stack<string>();
        var result = new List<(string Name, int Start, int End)>();
        bool seen = false;
        for (int i = 0; i < tokens.Length; i++)
        {
            string tokenKey = tokens[i].Value;
            string key = tokenKey[0] == '"' && tokenKey.Contains('.') ? tokenKey : tokenKey.Trim('"');
            if (key == "}")
            {
                if (!objects.TryPop(out _)) return [];
                continue;
            }
            if (i + 1 >= tokens.Length) continue;
            int value = i + 1;
            bool separator = tokens[value].Value is "=" or ":";
            if (separator) value++;
            if (value >= tokens.Length) return [];
            string prefix = objects.TryPeek(out var owner) ? owner + "." : "";
            if (tokens[value].Value == "{")
            {
                if (!ModuleName("scope." + key) || objects.Count >= 16) return [];
                objects.Push(prefix + key);
                i = value;
            }
            else if (tokens[value].Value == "[")
            {
                bool modules = prefix + key == "ktor.application.modules";
                if (modules && (seen || !separator)) return [];
                int depth = 1;
                for (i = value + 1; i < tokens.Length && depth != 0; i++)
                {
                    var token = tokens[i];
                    if (token.Value == "[") depth++;
                    else if (token.Value == "]") depth--;
                    else if (modules && token.Value != ",")
                    {
                        string name = token.Value.Trim('"');
                        if (!ModuleName(name) || depth != 1 || result.Count >= 32) return [];
                        result.Add((name, token.Index, token.Index + token.Length));
                    }
                }
                if (depth != 0) return [];
                seen |= modules;
                i--;
            }
            else if (value != i + 1)
            {
                if (prefix + key == "ktor.application.modules") return [];
                i = value;
            }
        }
        return objects.Count == 0 ? [.. result] : [];
    }
}
