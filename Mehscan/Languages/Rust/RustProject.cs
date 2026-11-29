using System.Collections.Concurrent;
using Tomlyn.Model;

namespace Mehscan;

internal sealed partial class RustProject
{
    private sealed record Module(string Target, string Name);
    private readonly Dictionary<RustDocument, List<Module>> physical = [];
    private readonly Dictionary<Module, List<(RustDocument Document, int Body)>> modules = [];
    private readonly Dictionary<string, Dictionary<string, string?>> dependencies = new(StringComparer.Ordinal);
    private readonly HashSet<Module> exportedModules = [];
    private readonly Dictionary<string, SourceFile> inputs;
    private readonly ConcurrentDictionary<string, Included> includes = new(StringComparer.Ordinal);
    private sealed record Included(string? Value);

    internal RustProject(RustDocument[] documents, IReadOnlyList<SourceFile> discovered, bool includeReviewQuestions)
    {
        sourceDocuments = documents;
        inputs = discovered.ToDictionary(file => file.Relative, StringComparer.Ordinal);
        var sources = documents.ToDictionary(document => document.Path, StringComparer.Ordinal);
        var manifests = ReadManifests(discovered);
        foreach (var (directory, manifest) in manifests)
        {
            if (Table(manifest, "package") is not {} package) continue;
            var lib = Table(manifest, "lib");
            var targets = new HashSet<string>(StringComparer.Ordinal);
            string? library = ResolveRelative(directory, TargetPath(lib) ?? "src/lib.rs");
            if (library != null && sources.ContainsKey(library)) targets.Add(library);
            if (manifest.TryGetValue("bin", out object? bins) && bins is TomlTableArray entries)
                foreach (var entry in entries)
                    if (TargetPath(entry) is {} path && ResolveRelative(directory, path) is {} target) targets.Add(target);
            if (!package.TryGetValue("autobins", out var auto) || auto is not false)
            {
                targets.Add(Join(directory, "src/main.rs"));
                string prefix = Join(directory, "src/bin/");
                foreach (string path in sources.Keys)
                {
                    if (!path.StartsWith(prefix, StringComparison.Ordinal)) continue;
                    string subpath = path[prefix.Length..];
                    if (!subpath.Contains('/') || subpath.EndsWith("/main.rs", StringComparison.Ordinal) && subpath.Count(c => c == '/') == 1)
                        targets.Add(path);
                }
            }
            foreach (var target in targets)
            {
                if (!sources.TryGetValue(target, out var document)) continue;
                dependencies[target] = Dependencies(directory, manifest, manifests, target == library ? null : library);
                IndexModules(document, sources);
            }
        }
        foreach (var document in documents)
        {
            document.BindProject(this);
            document.SetFileConfiguration(ReportConfiguration(document));
        }
        IndexMethods(documents);
        if (includeReviewQuestions) IndexCarrierEffects(documents);

    }

    private static string? TargetPath(TomlTable? target) => target != null && target.TryGetValue("path", out object? path) ? path as string : null;
    private static string Filename(string path) => path[(path.LastIndexOf('/') + 1)..];
    private static string JoinModule(string left, string right) => left.Length == 0 ? right : left + "::" + right;
    private static string ParentModule(string name) => name[..Math.Max(0, name.LastIndexOf("::", StringComparison.Ordinal))];
    private static string Directory(string path) => path[..Math.Max(0, path.LastIndexOf('/'))];
    private static string Join(string directory, string path) => directory.Length == 0 ? path : directory + "/" + path;

    private static string? ResolveRelative(string directory, string path)
    {
        if (path.Length == 0 || path.Contains('\\') || path.Contains(':') || path.StartsWith('/')) return null;
        var parts = new List<string>();
        foreach (string item in Join(directory, path).Split('/'))
        {
            if (item is "." or "") continue;
            if (item == "..")
            {
                if (parts.Count == 0) return null;
                parts.RemoveAt(parts.Count - 1);
            }
            else parts.Add(item);
        }
        return string.Join('/', parts);
    }

    internal string? IncludedText(RustDocument document, string path)
    {
        string? relative = ResolveRelative(Directory(document.Path), path);
        if (relative == null || !inputs.TryGetValue(relative, out var file)) return null;
        return includes.GetOrAdd(relative, _ =>
        {
            try
            {
                var text = new SourceText(file);
                return new(text.Bytes.Length <= 64 * 1024 ? text.Preview(0, text.Bytes.Length, false) : null);
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                return new(null);
            }
        }).Value;
    }

    internal (RustDocument Document, int Node)? Resolve(RustDocument document, int site, string path, string kind)
    {
        return physical.TryGetValue(document, out var roots) && roots.Count == 1 ?
            Find(roots[0] with { Name = document.InlineModule(site, roots[0].Name) }, path, kind, 0) : null;
    }

    internal string? CanonicalImport(RustDocument document, int site, string path)
    {
        if (!physical.TryGetValue(document, out var roots) || roots.Count != 1) return null;
        var origin = roots[0] with { Name = document.InlineModule(site, roots[0].Name) };
        return Find(origin, path, "use_declaration", 0) is { } import ?
            import.Document.ImportTarget(import.Node, path[(path.LastIndexOf("::", StringComparison.Ordinal) + 2)..]) : null;
    }

    private (RustDocument Document, int Node)? Find(Module origin, string path, string kind, int depth, bool exported = false)
    {
        if (depth >= 8 || path.Length == 0) return null;
        int split = path.LastIndexOf("::", StringComparison.Ordinal);
        string name = split < 0 ? path : path[(split + 2)..];
        string absolute = split < 0 ? origin.Name : path[..split].Replace("r#", "", StringComparison.Ordinal);
        if (split >= 0)
        {
            if (absolute == "crate") absolute = "";
            else if (absolute.StartsWith("crate::", StringComparison.Ordinal)) absolute = absolute[7..];
            else if (absolute == "self") absolute = origin.Name;
            else if (absolute.StartsWith("self::", StringComparison.Ordinal))
                absolute = origin.Name.Length == 0 ? absolute[6..] : origin.Name + "::" + absolute[6..];
            else if (absolute is "super" || absolute.StartsWith("super::", StringComparison.Ordinal))
            {
                string? parent = origin.Name;
                var parts = absolute.Split("::");
                int i = 0;
                for (; i < parts.Length && parts[i] == "super"; i++)
                {
                    if (parent.Length == 0) return null;
                    parent = parent[..Math.Max(0, parent.LastIndexOf("::", StringComparison.Ordinal))];
                }
                absolute = string.Join("::", new[] { parent }.Where(p => p.Length != 0).Concat(parts.Skip(i)));
            }
            else if (modules.ContainsKey(origin with { Name = JoinModule(origin.Name, absolute) }))
                absolute = JoinModule(origin.Name, absolute);
            else
            {
                int first = absolute.IndexOf("::", StringComparison.Ordinal);
                string alias = first < 0 ? absolute : absolute[..first];
                if (!dependencies.TryGetValue(origin.Target, out var imports) ||
                    !imports.TryGetValue(alias, out string? library) || library == null) return null;
                origin = new(library, "");
                absolute = first < 0 ? "" : absolute[(first + 2)..];
                exported = true;
            }
        }
        var module = origin with { Name = absolute };
        if (exported && !exportedModules.Contains(module)) return null;
        if (!modules.TryGetValue(module, out var sites) || sites.Count != 1) return null;
        var (document, body) = sites[0];
        int result = document.ModuleDeclaration(body, name, kind, exported);
        if (result >= 0) return (document, result);
        if (kind == "use_declaration")
            return document.ModuleImportSite(body, name, exported) is >= 0 and var import ? (document, import) : null;
        string? reexport = document.ModuleImport(body, name, exported);
        return reexport == null || reexport == path ? null : Find(module, reexport, kind, depth + 1);
    }
}

internal sealed partial class RustDocument
{
    internal int ModuleDeclaration(int body, string name, string kind, bool exported)
    {
        if (!declarations.TryGetValue(name, out var items)) return -1;
        int result = -1;
        foreach (int item in items)
        {
            if (Parent(item) != body || Kind(item) != kind || !Admitted(item) || Available(item).State != "always" ||
                exported && !IsExported(item)) continue;
            if (result >= 0) return -1;
            result = item;
        }
        return result;
    }

    internal bool IsExported(int node) => Children(node).Any(child => Kind(child) == "visibility_modifier" && Text(child) == "pub");

    internal string? ModuleImport(int body, string name, bool exported)
    {
        if (!imports.TryGetValue(name, out var entries)) return null;
        string? result = null;
        foreach (var entry in entries)
        {
            if (entry.Scope != body || Available(entry.Site).State != "always" || exported && !IsExported(entry.Site)) continue;
            if (result != null && result != entry.Path) return null;
            result = entry.Path;
        }
        return result;
    }

    internal int ModuleImportSite(int body, string name, bool exported)
    {
        if (!imports.TryGetValue(name, out var entries)) return -1;
        int site = -1;
        foreach (var entry in entries)
        {
            if (entry.Scope != body || Available(entry.Site).State != "always" || exported && !IsExported(entry.Site)) continue;
            if (site >= 0) return -1;
            site = entry.Site;
        }
        return site;
    }

    internal string? ImportTarget(int site, string name) =>
        imports.TryGetValue(name, out var entries) ? entries.FirstOrDefault(entry => entry.Site == site)?.Path : null;
}
