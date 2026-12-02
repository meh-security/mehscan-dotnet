namespace Mehscan;

internal sealed class PythonProject
{
    internal sealed record RouteObject(PythonDocument Document, int Node, string Framework, bool Root, string? Prefix);
    internal sealed record Mount(RouteObject Parent, string? Prefix, bool OverridesPrefix, Location Site);
    internal sealed record RouteBase(string Prefix, Location[] Sites);
    private readonly Dictionary<string, PythonDocument?> modules = new(StringComparer.Ordinal);
    private readonly Dictionary<string, PythonDocument?> absolute = new(StringComparer.Ordinal);
    private readonly Dictionary<RouteObject, List<Mount>> mounts = [];
    private readonly HashSet<string> moduleRoots = new(StringComparer.Ordinal);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<(PythonDocument Document, string Name, int Depth), bool?> wildcardExports = new();
    internal IReadOnlySet<string> LocalModules { get; }
    internal PythonTemplates Templates { get; }
    internal bool HasDrfRouterTypes { get; }

    internal PythonProject(PythonDocument[] documents, IReadOnlySet<string> localModules, List<SourceFile> discovered)
    {
        LocalModules = localModules;
        Templates = new(discovered);
        HasDrfRouterTypes = documents.Any(document => document.UsesDrfRouter);
        foreach (var document in documents)
        {
            string module = ModuleName(document.Path);
            Add(modules, module, document);
            var suffix = module;
            while (suffix.Length > 0)
            {
                Add(absolute, suffix, document);
                int dot = suffix.IndexOf('.');
                moduleRoots.Add(dot < 0 ? suffix : suffix[..dot]);
                if (dot < 0) break;
                suffix = suffix[(dot + 1)..];
            }
        }
        foreach (var document in documents) document.IndexRouteObjects(this);
        foreach (var document in documents) document.IndexDjangoRouteFactories(this);
        foreach (var document in documents) document.IndexRouteMounts(this);
        foreach (var document in documents) document.IndexRouteEntries(this);
        if (documents.FirstOrDefault(document => document.UsesConnexion) is {} connector)
            connector.IndexOpenApi(this, [.. discovered.Where(PythonDocument.OpenApiFile)]);
    }

    private static void Add(Dictionary<string, PythonDocument?> index, string name, PythonDocument document)
    {
        if (!index.TryAdd(name, document) && index[name] != document)
            index[name] = null;
    }

    private static string ModuleName(string path)
    {
        var stem = path[..path.LastIndexOf('.')];
        if (stem == "__init__") return "";
        if (stem.EndsWith("/__init__", StringComparison.Ordinal)) stem = stem[..^"/__init__".Length];
        return stem.Replace('/', '.');
    }

    internal bool HasModuleRoot(string name) => moduleRoots.Contains(name);

    internal RouteObject? ExportedRouter(PythonDocument importer, string name, int depth) =>
        depth > 0 && Export(importer, name) is {} target ? target.Document.RouteExport(target.Member, this, depth - 1) : null;

    internal (PythonDocument Document, int Function)? ExportedFunction(PythonDocument importer, string name, int depth) =>
        depth > 0 && Export(importer, name) is {} target ? target.Document.FunctionExport(target.Member, this, depth - 1) : null;

    internal (PythonDocument Document, int Class)? ExportedClass(PythonDocument importer, string name, int depth) =>
        depth > 0 && Export(importer, name) is {} target ? target.Document.ClassExport(target.Member, this, depth - 1) : null;

    internal (PythonDocument Document, int Class)? ExportedInstance(PythonDocument importer, string name, int depth) =>
        depth > 0 && Export(importer, name) is {} target ? target.Document.InstanceExport(target.Member, this, depth - 1) : null;

    internal bool ExportedAlchemyExtension(PythonDocument importer, string name, int depth) =>
        depth > 0 && Export(importer, name) is {} target && target.Document.AlchemyExtensionExport(target.Member, this, depth - 1);

    internal bool WildcardClass(PythonDocument importer, string module, string name, int depth,
        out (PythonDocument Document, int Class)? definition)
    {
        definition = null;
        string reference = module.EndsWith('.') ? module + name : module + "." + name;
        if (depth <= 0 || Export(importer, reference) is not {} target || ExportsThroughWildcard(target, depth) is not {} exported)
            return false;
        if (!exported) return true;
        definition = target.Document.ClassExport(target.Member, this, depth - 1);
        return definition != null;
    }

    internal bool? WildcardExports(PythonDocument importer, string module, string name, int depth = 8) =>
        Export(importer, module.EndsWith('.') ? module + name : module + "." + name) is {} target
            ? ExportsThroughWildcard(target, depth) : null;

    private bool? ExportsThroughWildcard((PythonDocument Document, string Member) target, int depth) =>
        wildcardExports.GetOrAdd((target.Document, target.Member, depth), static (key, project) =>
            key.Document.WildcardContains(key.Name, project, key.Depth), this);

    internal (Location Site, string Name)? ExportedEnvironment(PythonDocument importer, string name, int depth) =>
        depth > 0 && Export(importer, name) is {} target ? target.Document.EnvironmentExport(target.Member, this, depth - 1) : null;

    private (PythonDocument Document, string Member)? Export(PythonDocument importer, string name)
    {
        int separator = name.LastIndexOf('.');
        if (separator < 0 || separator == name.Length - 1) return null;
        string module = name[..separator];
        PythonDocument? document;
        if (name.StartsWith('.'))
        {
            int levels = name.AsSpan().IndexOfAnyExcept('.');
            string? directory = System.IO.Path.GetDirectoryName(importer.Path);
            for (int i = 1; i < levels && directory != null; i++) directory = System.IO.Path.GetDirectoryName(directory);
            if (directory == null && (levels > 1 || importer.Path.Contains('/'))) return null;
            string parent = directory?.Replace('/', '.').Replace('\\', '.') ?? "";
            string relative = separator < levels ? "" : name[levels..separator];
            string resolved = parent.Length == 0 || relative.Length == 0 ? parent + relative : parent + "." + relative;
            document = modules.GetValueOrDefault(resolved);
        }
        else if (!modules.TryGetValue(module, out document))
            document = absolute.GetValueOrDefault(module);
        return document == null ? null : (document, name[(separator + 1)..]);
    }

    internal void MountRouter(RouteObject child, Mount mount)
    {
        if (!mounts.TryGetValue(child, out var parents)) mounts[child] = parents = [];
        parents.Add(mount);
    }

    internal RouteBase[] Bases(RouteObject route, Location site) => Bases(route, site, 10);

    private RouteBase[] Bases(RouteObject route, Location added, int depth)
    {
        if (depth == 0) return [];
        if (!mounts.TryGetValue(route, out var parents)) return route.Prefix is {} prefix ? [new(prefix, [])] : [];
        List<RouteBase> output = [];
        foreach (var parent in parents)
        {
            if (parent.Prefix == null || route.Framework == "fastapi" && parent.Site.Path == added.Path &&
                parent.Site.Start.ByteOffset <= added.Start.ByteOffset) continue;
            string? childPrefix = parent.OverridesPrefix ? "" : route.Prefix;
            if (childPrefix == null) continue;
            foreach (var outer in Bases(parent.Parent, parent.Site, depth - 1))
            {
                if (output.Count == 16) return [];
                output.Add(new(Join(Join(outer.Prefix, parent.Prefix), childPrefix), [.. outer.Sites, parent.Site]));
            }
        }
        return [.. output];
    }

    internal static string Join(string prefix, string path)
    {
        if (prefix.Length == 0) return path;
        if (path.Length == 0) return prefix;
        return prefix.TrimEnd('/') + "/" + path.TrimStart('/');
    }
}
