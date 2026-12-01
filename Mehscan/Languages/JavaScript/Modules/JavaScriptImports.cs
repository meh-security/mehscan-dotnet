using System.Text.Json;

namespace Mehscan;

// Resolve literal tsconfig paths only against modules admitted by repository discovery.
internal sealed partial class JavaScriptImports
{
    private sealed record Mapping(string Prefix, string Suffix, bool Wildcard, string[] Targets);
    private sealed record Config(string Base, Mapping[] Mappings);
    private readonly Dictionary<string, Config> configs = new(StringComparer.Ordinal);
    private static readonly string[] Extensions = [".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"];

    internal JavaScriptImports(IEnumerable<SourceFile> discovered)
    {
        LoadPackages(discovered);
        foreach (var file in discovered.Where(f => Path.GetFileName(f.Relative) is "tsconfig.json" or "jsconfig.json")
                     .OrderBy(f => Path.GetFileName(f.Relative) == "tsconfig.json"))
        {
            string dir = Path.GetDirectoryName(file.Relative)?.Replace('\\', '/') ?? "";
            configs[dir] = new(dir, []);
            try
            {
                using var json = JsonDocument.Parse(SourceText.ReadBytes(file), new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
                if (json.RootElement.ValueKind != JsonValueKind.Object || !json.RootElement.TryGetProperty("compilerOptions", out var options) ||
                    options.ValueKind != JsonValueKind.Object) continue;
                string? root = options.TryGetProperty("baseUrl", out var baseUrl) && baseUrl.ValueKind == JsonValueKind.String ? baseUrl.GetString() : null;
                if (!options.TryGetProperty("paths", out var paths) || paths.ValueKind != JsonValueKind.Object) continue;
                var mappings = new List<Mapping>();
                foreach (var entry in paths.EnumerateObject())
                {
                    var pattern = entry.Name.Split('*');
                    if (pattern.Length > 2 || entry.Value.ValueKind != JsonValueKind.Array) continue;
                    string[] values = entry.Value.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!).ToArray();
                    mappings.Add(new(pattern[0], pattern.Length == 2 ? pattern[1] : "", pattern.Length == 2, values));
                }
                if (Join(dir, root ?? ".") is {} resolved) configs[dir] = new(resolved,
                    mappings.OrderBy(m => m.Wildcard).ThenByDescending(m => m.Prefix.Length).ToArray());
            }
            catch (Exception e) when (e is JsonException or IOException or InvalidDataException or UnauthorizedAccessException) { }
        }
    }

    private static string? Join(string directory, string module)
    {
        if (module.StartsWith('/') || module.Contains('\\') || module.Contains(':')) return null;
        var parts = directory.Split('/', StringSplitOptions.RemoveEmptyEntries).ToList();
        foreach (var part in module.Split('/'))
        {
            if (part is "." or "") continue;
            if (part != "..") parts.Add(part);
            else if (parts.Count > 0) parts.RemoveAt(parts.Count - 1);
            else return null;
        }
        return string.Join('/', parts);
    }

    internal static string? RelativePath(string importer, string specifier) =>
        Join(Path.GetDirectoryName(importer)?.Replace('\\', '/') ?? "", specifier);

    internal IEnumerable<string> Candidates(string path, string module, bool commonJs = false)
    {
        string dir = Path.GetDirectoryName(path)?.Replace('\\', '/') ?? "";
        if (module.StartsWith("./", StringComparison.Ordinal) || module.StartsWith("../", StringComparison.Ordinal))
        {
            if (Join(dir, module) is {} relative) yield return relative;
            yield break;
        }
        string name = PackageName(module);
        if (packages.TryGetValue(name, out var pkg))
        {
            if (pkg == null) yield break;
            string subpath = module == name ? "." : "." + module[name.Length..];
            if (pkg.Manifest.TryGetProperty("exports", out var map))
            {
                foreach (var target in PackageMapping(map, subpath, commonJs))
                    if (Join(pkg.Directory, target) is {} candidate) yield return candidate;
            }
            else
            {
                if (subpath == "." && pkg.Manifest.TryGetProperty("main", out var main) && main.ValueKind == JsonValueKind.String &&
                    Join(pkg.Directory, main.GetString()!) is {} entry) yield return entry;
                if (Join(pkg.Directory, subpath) is {} direct) yield return direct;
            }
            yield break;
        }
        for (;;)
        {
            if (module.StartsWith('#') && manifests.TryGetValue(dir, out var manifest))
            {
                if (manifest.TryGetProperty("imports", out var aliases))
                    foreach (string target in PackageMapping(aliases, module, commonJs))
                        if (Join(dir, target) is {} candidate) yield return candidate;
                yield break;
            }
            if (!module.StartsWith('#') && configs.TryGetValue(dir, out var config))
            {
                foreach (var m in config.Mappings)
                {
                    if (m.Wildcard ? module.Length < m.Prefix.Length + m.Suffix.Length || !module.StartsWith(m.Prefix, StringComparison.Ordinal) ||
                        !module.EndsWith(m.Suffix, StringComparison.Ordinal) : module != m.Prefix) continue;
                    string middle = module.Substring(m.Prefix.Length, module.Length - m.Prefix.Length - m.Suffix.Length);
                    foreach (string target in m.Targets)
                        if (Join(config.Base, target.Replace("*", middle)) is {} key) yield return key;
                    break;
                }
                yield break;
            }
            if (dir.Length == 0) yield break;
            dir = Path.GetDirectoryName(dir)?.Replace('\\', '/') ?? "";
        }
    }

    internal string? SourceTarget<T>(string from, string specifier, bool commonJs, IReadOnlyDictionary<string, T> files)
    {
        foreach (string path in Candidates(from, specifier, commonJs))
        {
            if (files.ContainsKey(path)) return path;
            foreach (string ext in Extensions)
                if (files.ContainsKey(path + ext)) return path + ext;
            foreach (string ext in Extensions)
                if (files.ContainsKey(path + "/index" + ext)) return path + "/index" + ext;
            if (Path.GetExtension(from) is not (".ts" or ".tsx" or ".mts" or ".cts")) continue;
            string[] alternates = Path.GetExtension(path) switch { ".js" => [".ts", ".tsx"], ".mjs" => [".mts"], ".cjs" => [".cts"], _ => [] };
            foreach (string ext in alternates)
                if (Path.ChangeExtension(path, ext) is var alternate && files.ContainsKey(alternate)) return alternate;
        }
        return null;
    }
}
