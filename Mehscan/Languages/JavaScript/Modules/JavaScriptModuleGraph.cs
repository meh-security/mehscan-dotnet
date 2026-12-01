using System.Collections.Concurrent;

namespace Mehscan;

internal sealed record JavaScriptImportEdge(string Module, string? Name, bool CommonJs = false);
internal sealed record JavaScriptModule(string Path, Dictionary<string, JavaScriptImportEdge> Exports, string[] Stars,
    JavaScriptImportEdge[] Imports, bool CommonJs, bool RuntimeExports);

internal sealed partial class JavaScriptDocument
{
    internal JavaScriptModule ModuleInfo(bool navigation = false)
    {
        if (HasUnsupportedSyntax) return new(path, [], [], [], false, false);
        var exports = new Dictionary<string, JavaScriptImportEdge>(StringComparer.Ordinal);
        var importedBindings = new Dictionary<string, JavaScriptImportEdge>(StringComparer.Ordinal);
        var imports = new HashSet<JavaScriptImportEdge>();
        var stars = new List<string>();
        HashSet<string>? replaced = navigation ? new(StringComparer.Ordinal) : null;
        bool commonJs = false;
        for (int n = 1; n < tree.Count; n++)
        {
            switch (Kind(n))
            {
                case "call_expression" when Text(Callee(n)) == "require":
                    if (Children(Field(n, "arguments")).ToArray() is [int arg] && ReviewString(arg) is {} required)
                        imports.Add(new(required, null, true));
                    break;
                case "assignment_expression":
                    string target = Member(Field(n, "left"));
                    if (target == "module.exports" || target.StartsWith("module.exports.", StringComparison.Ordinal) || target.StartsWith("exports.", StringComparison.Ordinal)) commonJs = true;
                    if (replaced != null && Scope(n) == 0)
                    {
                        if (Kind(Field(n, "left")) == "identifier") replaced.Add(target);
                        else if (commonJs) NavigationCommonJsExport(target, Field(n, "right"), exports);
                    }
                    break;
                case "augmented_assignment_expression" or "update_expression" when replaced != null && Scope(n) == 0:
                    int changed = Field(n, Kind(n) == "update_expression" ? "argument" : "left");
                    if (Kind(changed) == "identifier") replaced.Add(Text(changed));
                    break;
                case "import_statement":
                    if (navigation && tree[n].Parent != 0) break;
                    int sourceNode = Field(n, "source");
                    if (sourceNode < 0) break;
                    bool typeOnly = tree.Children(n).Any(i => Kind(i) == "type");
                    string module = Module(sourceNode);
                    foreach (int clause in Children(n).Where(i => Kind(i) == "import_clause"))
                    {
                        foreach (int part in Children(clause))
                        {
                            if (!typeOnly && Kind(part) == "identifier") imports.Add(new(module, "default"));
                            if (!typeOnly && Kind(part) == "namespace_import") imports.Add(new(module, null));
                            if (navigation && Kind(part) == "identifier")
                                importedBindings[Text(part)] = typeOnly ? new("", null) : new(module, "default");
                            if (navigation && Kind(part) == "namespace_import")
                                foreach (int local in Children(part).Where(i => Kind(i) == "identifier")) importedBindings[Text(local)] = new("", null);
                            if (Kind(part) == "named_imports")
                                foreach (int spec in Children(part).Where(i => Kind(i) == "import_specifier"))
                                {
                                    string name = Text(Field(spec, "name")), alias = Text(Field(spec, "alias"));
                                    bool erased = typeOnly || tree.Children(spec).Any(i => Kind(i) == "type");
                                    var edge = erased ? new JavaScriptImportEdge("", null) : new(module, name);
                                    importedBindings[alias.Length == 0 ? name : alias] = edge;
                                    if (!erased) imports.Add(edge);
                                }
                        }
                    }
                    break;
                case "export_statement":
                    if (navigation && tree[n].Parent != 0) break;
                    if (tree.Text(n).StartsWith("export type "u8)) break;
                    int src = Field(n, "source"), decl = Field(n, "declaration");
                    string from = src >= 0 ? Module(src) : "";
                    if (from.Length > 0) imports.Add(new(from, null));
                    bool isDefault = tree.Children(n).Any(i => Kind(i) == "default");
                    if (decl < 0) decl = Field(n, "value");
                    if (decl >= 0)
                    {
                        IEnumerable<int> names = Kind(decl) == "identifier" ? [decl] : Field(decl, "name") is >= 0 and var name ? [name] :
                            Children(decl).Where(i => Kind(i) == "variable_declarator").Select(i => Field(i, "name"));
                        foreach (int id in names.Where(i => Kind(i) == "identifier"))
                            exports[isDefault ? "default" : Text(id)] = new("", Text(id));
                    }
                    foreach (int clause in Children(n).Where(i => Kind(i) == "export_clause"))
                        foreach (int spec in Children(clause).Where(i => Kind(i) == "export_specifier" && !tree.Text(i).StartsWith("type "u8)))
                        {
                            string name = Text(Field(spec, "name")), alias = Text(Field(spec, "alias"));
                            exports[alias.Length == 0 ? name : alias] = new(from, name);
                        }
                    if (from.Length > 0 && tree.Children(n).Any(i => Kind(i) == "*")) stars.Add(from);
                    break;
            }
        }
        foreach (var (name, edge) in exports.ToArray())
        {
            if (edge.Module.Length != 0 || edge.Name == null) continue;
            if (replaced?.Contains(edge.Name) == true) exports[name] = new("", null);
            else if (importedBindings.TryGetValue(edge.Name, out var imported)) exports[name] = imported;
        }
        return new(path, exports, [.. stars], [.. imports], commonJs, true);
    }

    private void NavigationCommonJsExport(string target, int value, Dictionary<string, JavaScriptImportEdge> exports)
    {
        if (target == "module.exports")
        {
            exports["default"] = new("", Kind(value) == "identifier" ? Text(value) : null);
            if (Kind(value) == "object")
                foreach (int item in Children(value))
                {
                    if (Kind(item) == "shorthand_property_identifier") exports[Text(item)] = new("", Text(item));
                    else if (Kind(item) == "pair" && Kind(Field(item, "key")) == "property_identifier")
                        exports[Text(Field(item, "key"))] = new("", Kind(Field(item, "value")) == "identifier" ? Text(Field(item, "value")) : null);
                }
        }
        else
        {
            string[] member = target.Split('.');
            if (member is ["exports", _] or ["module", "exports", _])
                exports[member[^1]] = new("", Kind(value) == "identifier" ? Text(value) : null);
        }
    }
}

internal sealed class JavaScriptModuleGraph
{
    private readonly JavaScriptImports resolver;
    private readonly Dictionary<string, JavaScriptModule> modules;
    private readonly ConcurrentDictionary<(string Path, string Name), (string Module, string Name)?> resolvedExports = new();

    internal JavaScriptModuleGraph(JavaScriptImports resolver, IEnumerable<JavaScriptDocument> documents)
    {
        this.resolver = resolver;
        modules = documents.Select(d => d.ModuleInfo()).ToDictionary(m => m.Path, StringComparer.Ordinal);
    }

    private JavaScriptModule? Target(string from, string specifier, bool commonJs) =>
        resolver.SourceTarget(from, specifier, commonJs, modules) is {} path ? modules[path] : null;

    private (string Module, string Name)? Resolve(JavaScriptModule owner, string name, HashSet<(string, string)> seen, ref int work, ref bool incomplete)
    {
        if (!owner.RuntimeExports || ++work > 256 || seen.Count >= 8 || !seen.Add((owner.Path, name))) { incomplete = true; return null; }
        try
        {
            if (owner.Exports.TryGetValue(name, out var edge))
            {
                if (edge.Name is not {} next) return null;
                if (edge.Module.Length == 0) return (JavaScriptDocument.ModuleKey(owner.Path), next);
                return Target(owner.Path, edge.Module, edge.CommonJs) is {} source ? Resolve(source, next, seen, ref work, ref incomplete) : null;
            }
            if (owner.CommonJs) return (JavaScriptDocument.ModuleKey(owner.Path), name);
            if (name == "default") return null;
            (string Module, string Name)? found = null;
            foreach (string star in owner.Stars)
            {
                if (Target(owner.Path, star, false) is not {} source) { incomplete = true; return null; }
                var resolved = Resolve(source, name, seen, ref work, ref incomplete);
                if (incomplete) return null;
                if (resolved is not {} candidate) continue;
                if (found != null && found != candidate) { incomplete = true; return null; }
                found = candidate;
            }
            return found;
        }
        finally { seen.Remove((owner.Path, name)); }
    }

    private (string Module, string Name)? ResolveExport(JavaScriptModule owner, string name) =>
        resolvedExports.GetOrAdd((owner.Path, name), static (key, graph) =>
        {
            int work = 0;
            bool incomplete = false;
            var result = graph.Resolve(graph.modules[key.Path], key.Name, [], ref work, ref incomplete);
            return incomplete ? null : result;
        }, this);

    internal (string Module, string Name)? Resolve(string from, string specifier, string name, bool commonJs) =>
        Target(from, specifier, commonJs) is {} source ? ResolveExport(source, name) : null;

    internal string[] Diagnostics()
    {
        var edges = new SortedSet<string>(StringComparer.Ordinal);
        var exports = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var owner in modules.Values)
            foreach (var edge in owner.Imports)
            {
                var target = Target(owner.Path, edge.Module, edge.CommonJs);
                if (target == null)
                {
                    if (edge.Module.StartsWith('.') || edge.Module.StartsWith('/') || edge.Module.StartsWith('#') || resolver.IsWorkspace(edge.Module))
                        edges.Add($"{owner.Path}: {edge.Module} ({resolver.Failure(edge.Module)})");
                }
                else if (edge.Name != null)
                {
                    if (ResolveExport(target, edge.Name) == null) exports.Add(target.Path + "#" + edge.Name);
                }
            }
        var messages = new List<string>();
        if (edges.Count > 0) messages.Add($"Node module resolution: {edges.Count} unique unresolved edges; examples: {string.Join("; ", edges.Take(8))}. Missing links are not safety verdicts.");
        if (exports.Count > 0) messages.Add($"Node exports: {exports.Count} unresolved, ambiguous or bounded export lookups; examples: {string.Join("; ", exports.Take(8))}. No target was inferred for these lookups.");
        return [.. messages];
    }
}
