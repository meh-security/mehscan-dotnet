using System.Text;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace Mehscan;

internal static class KotlinKtorConfiguration
{
    internal sealed record Module(string Project, string Name, Location Declaration, Location[] Dependencies);
    private static readonly string[] JvmSourceSets = ["main", "jvmMain"];

    internal static IEnumerable<Module> Read(SourceFile[] files)
    {
        Dictionary<string, SourceFile>? hocon = null;
        foreach (var file in files)
        {
            string name = Path.GetFileName(file.Relative);
            if (name is not ("application.conf" or "application.yaml" or "application.yml") ||
                Project(file.Relative, "resources") is not {} project ||
                Repository.IsNonproduction(file.Relative)) continue;
            if (name == "application.conf")
            {
                hocon ??= files.Where(f => !Repository.IsNonproduction(f.Relative) && !f.IsLink &&
                    f.Relative.EndsWith(".conf", StringComparison.Ordinal))
                    .ToDictionary(f => f.Relative, StringComparer.Ordinal);
                foreach (var (entry, dependencies) in KotlinHoconModules.Read(file, hocon))
                    yield return new(project, entry.Text, entry.Location, dependencies);
                continue;
            }
            var entries = ReadYaml(file);
            foreach (var entry in entries)
                yield return new(project, entry.Text, entry.Location, []);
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

    private static SourceMatch[] ReadYaml(SourceFile file)
    {
        try
        {
            if (ConfigText(file) is not {} config) return [];
            return YamlModules(config.Text).Where(p => ModuleName(p.Name))
                .Select(p => new SourceMatch(p.Name, CharacterLocation(config.Source, config.Text, p.Start, p.End))).ToArray();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or YamlException)
        {
            return [];
        }
    }

    internal static (SourceText Source, string Text)? ConfigText(SourceFile file)
    {
        if (new FileInfo(file.FullPath).Length > 64 * 1024) return null;
        var source = new SourceText(file);
        return (source, Encoding.UTF8.GetString(source.Bytes));
    }

    internal static Location CharacterLocation(SourceText source, string text, int start, int end) =>
        source.Locate(Encoding.UTF8.GetByteCount(text.AsSpan(0, start)), Encoding.UTF8.GetByteCount(text.AsSpan(0, end)));

    internal static bool ModuleName(string value) => value.Contains('.') && PropertyPath(value);

    internal static bool PropertyPath(string value) => value.Split('.') is {} parts &&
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

}
