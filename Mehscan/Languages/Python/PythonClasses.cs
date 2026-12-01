namespace Mehscan;

internal sealed partial class PythonDocument
{
    internal (PythonDocument Document, int Class)? ClassExport(string name, PythonProject project, int depth)
    {
        if (moduleClasses.TryGetValue(name, out int owner) && WildcardsLeave(0, name, owner)) return (this, owner);
        if (names.GetValueOrDefault((0, name)) is {} imported && WildcardsLeave(0, name, imported.Location))
            return project.ExportedClass(this, imported.Canonical, depth);
        if (wildcardImports.Contains(0))
        {
            if (unresolvedModuleWildcard || moduleWildcardImports.Count > 32 || depth <= 0) return null;
            (PythonDocument Document, int Class)? importedClass = null;
            foreach (var (module, _) in moduleWildcardImports)
            {
                if (!project.WildcardClass(this, module, name, depth, out var candidate)) return null;
                if (candidate == null) continue;
                if (importedClass != null || names.ContainsKey((0, name))) return null;
                importedClass = candidate;
            }
            if (importedClass != null) return importedClass;
        }
        return null;
    }

    internal bool? WildcardContains(string name, PythonProject project, int depth)
    {
        var key = (0, "__all__");
        if (names.ContainsKey(key))
        {
            if (!initializers.TryGetValue(key, out var assignment) || !AtModuleTop(assignment.Site) ||
                Kind(assignment.Value) is not ("tuple" or "list")) return null;
            var declared = Children(assignment.Value).Select(String).ToArray();
            return declared.Any(value => value == null) ? null : declared.Contains(name);
        }
        if (depth <= 0 || unresolvedModuleWildcard || moduleWildcardImports.Count > 32 || names.ContainsKey((0, "__getattr__")) ||
            source.Bytes.AsSpan().IndexOf("globals"u8) >= 0 || source.Bytes.AsSpan().IndexOf("exec("u8) >= 0) return null;
        if (name.StartsWith('_')) return false;
        if (names.ContainsKey((0, name))) return true;
        bool unknown = false;
        foreach (var (module, _) in moduleWildcardImports)
        {
            var exported = project.WildcardExports(this, module, name, depth - 1);
            if (exported == true) return true;
            unknown |= exported == null;
        }
        return unknown ? null : false;
    }

    private (PythonDocument Document, int Class)? OwnedClass(int reference, PythonProject project)
    {
        if (Kind(reference) == "identifier")
        {
            string name = Text(reference);
            foreach (int scope in LookupScopes(reference))
            {
                if (!names.ContainsKey((scope, name)))
                {
                    if (WildcardsLeave(scope, name, -1)) continue;
                    return scope == 0 && moduleWildcardImports.All(star => star.Site < reference) ? ClassExport(name, project, 8) : null;
                }
                if (scope == 0 && moduleClasses.TryGetValue(name, out int owner) && owner < reference && WildcardsLeave(scope, name, owner))
                    return (this, owner);
                break;
            }
        }
        return Resolve(reference, project.LocalModules, allowProject: true) is {} imported ? project.ExportedClass(this, imported.Canonical, 8) : null;
    }

    private bool HasDecorator(int node) => Kind(tree[node].Parent) == "decorated_definition";

    private bool DirectClassAssignment(int owner, int site) => tree[tree[site].Parent].Parent == Field(owner, "body");
}
