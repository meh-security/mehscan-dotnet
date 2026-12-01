namespace Mehscan;

internal sealed class PhpProject
{
    private readonly Dictionary<string, PhpDocument> files;
    private readonly HashSet<string> functions;
    private readonly Dictionary<string, PhpDocument.Reference?> classes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<(string Parent, PhpRouteSettings Settings)>> routeMounts = new(StringComparer.Ordinal);
    internal PhpDocument.MiddlewareIndex Middleware { get; } = new();
    internal Dictionary<string, List<OperandFact>> Configuration { get; }

    internal PhpProject(PhpDocument[] documents, IEnumerable<SourceFile> discovered)
    {
        Configuration = PhpConfiguration.Read(discovered);
        files = documents.ToDictionary(doc => doc.Path, StringComparer.Ordinal);
        functions = documents.SelectMany(doc => doc.Functions).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var doc in documents)
        foreach (var (name, site, function) in doc.Symbols)
            if (!function && !classes.TryAdd(name, new(doc, site))) classes[name] = null;
    }

    internal bool IsFunction(string name) => functions.Contains(name);
    internal bool IsClass(string name) => classes.ContainsKey(name);
    internal bool Declared(string name, bool function) => function ? IsFunction(name) : IsClass(name);
    internal PhpDocument.Reference? Declaration(string name, bool function) => !function ? classes.GetValueOrDefault(name) : null;
    internal PhpDocument? File(string path) => files.GetValueOrDefault(path);

    internal void AddRouteMount(string target, string parent, PhpRouteSettings settings)
    {
        if (target == parent || !files.ContainsKey(target)) return;
        if (!routeMounts.TryGetValue(target, out var entries)) routeMounts[target] = entries = [];
        if (entries.Count < 12) entries.Add((parent, settings));
    }

    internal IEnumerable<PhpRouteSettings> RouteBases(string file, int depth = 8)
    {
        if (depth == 0) yield break;
        if (!routeMounts.TryGetValue(file, out var entries))
        {
            yield return PhpRouteSettings.Empty;
            yield break;
        }
        foreach (var (parent, settings) in entries)
        foreach (var inherited in RouteBases(parent, depth - 1))
            yield return inherited.Then(settings);
    }
}
