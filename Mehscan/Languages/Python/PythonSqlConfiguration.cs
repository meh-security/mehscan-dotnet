namespace Mehscan;

internal sealed partial class PythonDocument
{
    internal (Location Site, string Name)? EnvironmentExport(string name, PythonProject project, int depth)
    {
        var key = (0, name);
        if (wildcardImports.Contains(0)) return null;
        if (initializers.TryGetValue(key, out var initializer) && AtModuleTop(initializer.Site))
            return EnvironmentCall(initializer.Value, project.LocalModules);
        return names.GetValueOrDefault(key) is {} imported ? project.ExportedEnvironment(this, imported.Canonical, depth) : null;
    }

    private (Location Site, string Name)? EnvironmentCall(int node, IReadOnlySet<string> localModules)
    {
        if (Kind(node) == "call" && Resolve(Field(node, "function"), localModules)?.Canonical == "os.getenv")
        {
            var args = new PythonArguments(this, Field(node, "arguments"));
            // Runtime may fall back to the default. Bound it to a static string or None.
            if (args.OpaqueKeywords || !args.FixedPositionalCount || args.PositionalCount > 2 ||
                args.Operand(1, "default") is >= 0 and var fallback && Kind(fallback) != "none" && String(fallback) == null)
                return null;
            int key = args.Operand(0, "key");
            if (String(key) is { Length: > 0 } name) return (Locate(node), name);
        }
        if (Kind(node) == "subscript" && Resolve(Field(node, "value"), localModules)?.Canonical == "os.environ" &&
            String(Field(node, "subscript")) is { Length: > 0 } variable)
            return (Locate(node), variable);
        return null;
    }

    private OperandFact[]? SqlEnvironmentFacts(int query, PythonProject project)
    {
        List<(Location Site, string Name)> sources = [];
        int budget = 32;
        if (!Collect(query) || sources.Count == 0) return null;
        return [.. sources.Distinct().Select(origin => new OperandFact("query_producer", "semantic_definition", origin.Site,
            "environment variable: " + origin.Name, ["effective_configuration", "sql_interpretation"]))];

        bool Collect(int node)
        {
            node = UnwrapSql(node);
            if (--budget < 0) return false;
            if (EnvironmentCall(node, project.LocalModules) is {} direct)
            {
                sources.Add(direct);
                return true;
            }
            switch (Kind(node))
            {
                case "identifier":
                    if (Initializer(node) is >= 0 and var initializer) return Collect(initializer);
                    if (Resolve(node, project.LocalModules, allowProject: true) is not {} imported ||
                        project.ExportedEnvironment(this, imported.Canonical, 6) is not {} exported) return false;
                    sources.Add(exported);
                    return true;
                case "string":
                    foreach (int interpolation in Children(node).Where(child => Kind(child) == "interpolation"))
                        if (!Collect(Field(interpolation, "expression")) ||
                            Children(interpolation).Any(child => Kind(child) == "format_specifier")) return false;
                    return true;
                case "concatenated_string":
                    return Children(node).All(Collect);
                case "binary_operator" when Name(node, "operator") == "+":
                    return Collect(Field(node, "left")) && Collect(Field(node, "right"));
                default:
                    return false;
            }
        }
    }
}
