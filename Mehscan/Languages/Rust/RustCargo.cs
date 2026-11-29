using Tomlyn;
using Tomlyn.Model;

namespace Mehscan;

internal sealed partial class RustProject
{
    private static Dictionary<string, TomlTable> ReadManifests(IReadOnlyList<SourceFile> discovered)
    {
        var manifests = new Dictionary<string, TomlTable>(StringComparer.Ordinal);
        foreach (var input in discovered)
        {
            if (Filename(input.Relative) != "Cargo.toml") continue;
            try
            {
                var text = new SourceText(input);
                var table = TomlSerializer.Deserialize(text.Preview(0, text.Bytes.Length, false), AdvisoryTomlContext.Default.TomlTable);
                if (table != null) manifests.Add(Directory(input.Relative), table);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or TomlException)
            {
                // A damaged manifest supplies no dependency bindings.
            }
        }
        return manifests;
    }

    private static TomlTable? Table(TomlTable? table, string key) =>
        table?.TryGetValue(key, out var value) == true ? value as TomlTable : null;

    private static string? String(TomlTable? table, string key) =>
        table?.TryGetValue(key, out var value) == true ? value as string : null;

    private static Dictionary<string, string?> Dependencies(string directory, TomlTable manifest,
        Dictionary<string, TomlTable> manifests, string? ownLibrary)
    {
        var dependencies = new Dictionary<string, string?>(StringComparer.Ordinal);
        string? name = String(Table(manifest, "lib"), "name") ?? String(Table(manifest, "package"), "name");
        if (ownLibrary != null && name != null) Register(name, ownLibrary);

        if (Table(manifest, "dependencies") is not {} declared) return dependencies;
        foreach (var (alias, entry) in declared)
        {
            if (entry is not TomlTable specification || SourceDependency(alias, specification) is not {} dependency) continue;
            var (basePath, dependencyPath, package) = dependency;
            string? packageDirectory = ResolveRelative(basePath, dependencyPath);
            if (packageDirectory == null || !manifests.TryGetValue(packageDirectory, out var target) ||
                String(Table(target, "package"), "name") != (package ?? alias)) continue;
            string? library = ResolveRelative(packageDirectory, TargetPath(Table(target, "lib")) ?? "src/lib.rs");
            if (library != null) Register(alias, library);
        }
        return dependencies;

        void Register(string alias, string target)
        {
            alias = alias.Replace('-', '_');
            if (!dependencies.TryAdd(alias, target) && dependencies[alias] != target) dependencies[alias] = null;
        }

        (string BasePath, string Path, string? Package)? SourceDependency(string alias, TomlTable specification)
        {
            if (String(specification, "path") is {} local) return (directory, local, String(specification, "package"));
            if (!specification.TryGetValue("workspace", out var inherited) || inherited is not true) return null;
            string? workspace = String(Table(manifest, "package"), "workspace");
            if (workspace != null)
            {
                string? key = ResolveRelative(directory, workspace);
                return key != null && manifests.TryGetValue(key, out var explicitRoot) ? WorkspaceDependency(alias, explicitRoot, key) : null;
            }
            for (string current = directory;; current = Directory(current))
            {
                if (manifests.TryGetValue(current, out var root) && Table(root, "workspace") != null)
                    return WorkspaceDependency(alias, root, current);
                if (current.Length == 0) return null;
            }
        }

        (string, string, string?)? WorkspaceDependency(string alias, TomlTable root, string current)
        {
            var entry = Table(Table(Table(root, "workspace"), "dependencies"), alias);
            return String(entry, "path") is {} path ? (current, path, String(entry, "package")) : null;
        }
    }
}
