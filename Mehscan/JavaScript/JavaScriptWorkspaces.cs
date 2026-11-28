using System.Text.Json;
using System.Text.RegularExpressions;
using YamlDotNet.RepresentationModel;

namespace Mehscan;

internal sealed partial class JavaScriptImports
{
    private sealed record Package(string Directory, JsonElement Manifest);
    private readonly Dictionary<string, Package?> packages = new(StringComparer.Ordinal);
    private readonly Dictionary<string, JsonElement> manifests = new(StringComparer.Ordinal);

    private void LoadPackages(IEnumerable<SourceFile> files)
    {
        var patterns = new List<string>();
        foreach (var file in files)
        {
            if (Path.GetFileName(file.Relative) != "package.json" && file.Relative != "pnpm-workspace.yaml") continue;
            try
            {
                if (new FileInfo(file.FullPath).Length > 1024 * 1024) continue;
                if (file.Relative == "pnpm-workspace.yaml")
                {
                    var yaml = new YamlStream();
                    using var reader = File.OpenText(file.FullPath);
                    yaml.Load(reader);
                    if (yaml.Documents.FirstOrDefault()?.RootNode is YamlMappingNode root && root.Children.TryGetValue("packages", out var node) && node is YamlSequenceNode sequence)
                        patterns.AddRange(sequence.Children.OfType<YamlScalarNode>().Select(n => n.Value).OfType<string>());
                    continue;
                }
                using var json = JsonDocument.Parse(SourceText.ReadBytes(file));
                if (json.RootElement.ValueKind != JsonValueKind.Object) continue;
                string dir = Path.GetDirectoryName(file.Relative)?.Replace('\\', '/') ?? "";
                manifests[dir] = json.RootElement.Clone();
                if (dir.Length != 0 || !json.RootElement.TryGetProperty("workspaces", out var members)) continue;
                if (members.ValueKind == JsonValueKind.Object && !members.TryGetProperty("packages", out members)) continue;
                if (members.ValueKind == JsonValueKind.Array) patterns.AddRange(members.EnumerateArray().Where(p => p.ValueKind == JsonValueKind.String).Select(p => p.GetString()!));
            }
            catch (Exception e) when (e is JsonException or IOException or InvalidDataException or UnauthorizedAccessException or YamlDotNet.Core.YamlException) { }
        }
        var globs = patterns.Where(p => p.Length is > 0 and < 1024).Select(p =>
        {
            bool exclude = p.StartsWith('!');
            string text = (exclude ? p[1..] : p).TrimEnd('/');
            if (text.StartsWith("./", StringComparison.Ordinal)) text = text[2..];
            string pattern = Regex.Escape(text).Replace(@"\*\*/", "(?:.*/)?").Replace(@"\*\*", ".*").Replace(@"\*", "[^/]*").Replace(@"\?", "[^/]");
            return (exclude, Pattern: new Regex("^" + pattern + "$", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking));
        }).ToArray();
        foreach (var (dir, manifest) in manifests)
        {
            if (dir.Length != 0 && (!globs.Any(g => !g.exclude && g.Pattern.IsMatch(dir)) || globs.Any(g => g.exclude && g.Pattern.IsMatch(dir)))) continue;
            if (!manifest.TryGetProperty("name", out var value) || value.ValueKind != JsonValueKind.String || value.GetString() is not { Length: > 0 } name) continue;
            if (!packages.TryAdd(name, new(dir, manifest))) packages[name] = null;
        }
    }

    private static string PackageName(string module)
    {
        int slash = module.IndexOf('/');
        if (slash >= 0 && module.StartsWith('@')) slash = module.IndexOf('/', slash + 1);
        return slash < 0 ? module : module[..slash];
    }
    internal bool IsWorkspace(string module) => packages.ContainsKey(PackageName(module));
    internal string Failure(string module) => packages.TryGetValue(PackageName(module), out var pkg) && pkg == null ? "duplicate_workspace_name" : "target_unavailable_or_not_exported";

    private static IEnumerable<string> PackageTargets(JsonElement target, bool commonJs, string? wildcard)
    {
        if (target.ValueKind == JsonValueKind.String)
        {
            string? value = target.GetString();
            if (value?.StartsWith("./", StringComparison.Ordinal) == true && !value.Split('/').Skip(1).Any(p => p is ".." or "." or "node_modules"))
                yield return wildcard == null ? value : value.Replace("*", wildcard, StringComparison.Ordinal);
        }
        else if (target.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in target.EnumerateArray())
                foreach (string value in PackageTargets(item, commonJs, wildcard)) yield return value;
        }
        else if (target.ValueKind == JsonValueKind.Object)
            foreach (var condition in target.EnumerateObject())
                if (condition.Name is "node" or "default" || condition.Name == (commonJs ? "require" : "import"))
                {
                    foreach (string value in PackageTargets(condition.Value, commonJs, wildcard)) yield return value;
                    yield break;
                }
    }

    private static IEnumerable<string> PackageMapping(JsonElement map, string subpath, bool commonJs)
    {
        if (map.ValueKind != JsonValueKind.Object || !map.EnumerateObject().Any(p => p.Name.StartsWith('.') || p.Name.StartsWith('#')))
            return subpath == "." ? PackageTargets(map, commonJs, null) : [];
        if (map.TryGetProperty(subpath, out var exact)) return PackageTargets(exact, commonJs, null);
        foreach (var p in map.EnumerateObject().Where(p => p.Name.Contains('*')).OrderByDescending(p => p.Name.IndexOf('*')).ThenByDescending(p => p.Name.Length))
        {
            int star = p.Name.IndexOf('*');
            string prefix = p.Name[..star], suffix = p.Name[(star + 1)..];
            if (subpath.Length >= prefix.Length + suffix.Length && subpath.StartsWith(prefix, StringComparison.Ordinal) && subpath.EndsWith(suffix, StringComparison.Ordinal))
                return PackageTargets(p.Value, commonJs, subpath.Substring(prefix.Length, subpath.Length - prefix.Length - suffix.Length));
        }
        return [];
    }
}
