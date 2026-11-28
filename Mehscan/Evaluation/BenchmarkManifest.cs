using System.Globalization;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;
using Mehscan.Reporting;

namespace Mehscan;

internal static class BenchmarkManifest
{
    internal static YamlMappingNode Load(string root, string path)
    {
        using var reader = File.OpenText(Resolve(root, path));
        var yaml = new YamlStream();
        try { yaml.Load(reader); }
        catch (YamlException e) { throw new InvalidDataException($"Invalid benchmark YAML: {e.Message}", e); }
        return yaml.Documents.Count == 1 && yaml.Documents[0].RootNode is YamlMappingNode map ? map : throw new InvalidDataException("Expected one manifest mapping");
    }

    internal static string Resolve(string root, string path)
    {
        string resolved = ChangedPaths.Resolve(Path.GetFullPath(path, root));
        if (!File.Exists(resolved) && !Directory.Exists(resolved))
            throw new InvalidDataException($"benchmark path {path} could not be resolved: No such file or directory (os error 2)");
        string relative = Path.GetRelativePath(root, resolved);
        if (relative == ".." || relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) || Path.IsPathRooted(relative))
            throw new InvalidDataException($"benchmark path escapes the workspace: {path}");
        return resolved;
    }

    internal static YamlMappingNode Map(this YamlNode node, string key) => Member(node, key) as YamlMappingNode ?? throw Invalid(key);
    internal static IEnumerable<YamlNode> Seq(this YamlNode node, string key, bool optional = false) =>
        Member(node, key) switch { YamlSequenceNode seq => seq.Children, null when optional => [], _ => throw Invalid(key) };
    internal static string Text(this YamlNode node, string field) => Scalar(Member(node, field), field);
    internal static string Scalar(YamlNode? node, string field) => node is YamlScalarNode { Value: {} s } ? s : throw Invalid(field);
    internal static string[] Strings(this YamlNode node, string key, bool optional = false) => node.Seq(key, optional).Select(n => Scalar(n, key)).ToArray();
    internal static ulong Count(this YamlNode node, string field, ulong? fallback = null) =>
        Member(node, field) == null && fallback != null ? fallback.Value :
        ulong.TryParse(node.Text(field), NumberStyles.None, CultureInfo.InvariantCulture, out ulong n) ? n : throw Invalid(field);
    internal static bool Has(this YamlNode node, string field) => Member(node, field) != null;
    internal static string Capability(string value) => FindingContract.FamilyOrder.Value.ContainsKey(value) ? value : throw Invalid("capability");
    private static YamlNode? Member(YamlNode node, string key)
    {
        if (node is not YamlMappingNode map) throw Invalid(key);
        return map.Children.TryGetValue(key, out var value) ? value : null;
    }
    private static InvalidDataException Invalid(string name) => new($"Invalid benchmark manifest field {name}");
}
