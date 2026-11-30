namespace Mehscan;

internal sealed partial class PythonDocument
{
    private bool ModuleFunction(int node)
    {
        int parent = tree[node].Parent;
        return parent == 0 || Kind(parent) == "decorated_definition" && tree[parent].Parent == 0;
    }

    internal (PythonDocument Document, int Function)? FunctionExport(string name, PythonProject project, int depth)
    {
        if (wildcardImports.Contains(0)) return null;
        if (moduleFunctions.TryGetValue(name, out int function)) return (this, function);
        return names.GetValueOrDefault((0, name)) is {} imported ? project.ExportedFunction(this, imported.Canonical, depth) : null;
    }

    private (string Access, string[] Guards, OperandFact[] Facts) DjangoPolicy(int handler, PythonProject project)
    {
        (PythonDocument Document, int Function)? owned = Kind(handler) == "identifier" &&
            scopes[handler] == 0 && moduleFunctions.TryGetValue(Text(handler), out int local) && local < handler ? (this, local) :
            Resolve(handler, project.LocalModules, allowProject: true) is {} imported ? project.ExportedFunction(this, imported.Canonical, 8) : null;
        if (owned is not {} callable) return ("unknown", [], []);
        return callable.Document.DjangoDecorators(callable.Function, project.LocalModules);
    }

    private (string Access, string[] Guards, OperandFact[] Facts) DjangoDecorators(int function, IReadOnlySet<string> localModules)
    {
        List<string> guards = [];
        List<OperandFact> facts = [];
        string access = "unknown";
        int decorated = tree[function].Parent;
        if (Kind(decorated) != "decorated_definition") return (access, [], []);
        foreach (int decorator in Children(decorated).Where(child => Kind(child) == "decorator"))
        {
            int value = Children(decorator).FirstOrDefault(-1);
            string? canonical = Resolve(Kind(value) == "call" ? Field(value, "function") : value, localModules)?.Canonical;
            if (canonical is "django.contrib.auth.decorators.login_required")
            {
                if (access == "unknown") access = "authenticated";
                guards.Add("login_required");
            }
            else if (canonical == "django.contrib.auth.decorators.permission_required" && Kind(value) == "call" &&
                String(new PythonArguments(this, Field(value, "arguments")).Operand(0, "perm")) is { Length: > 0 } permission)
            {
                access = "role_restricted";
                guards.Add("permission_required:" + permission);
            }
            else continue;
            facts.Add(new("route_guard", "semantic_definition", Locate(decorator), canonical!, ["runtime_wrapper", "authorization_policy"]));
        }
        return (access, [.. guards], [.. facts]);
    }

    private OperandFact[] FastApiDependencies(int handler, PythonArguments args, IReadOnlySet<string> localModules)
    {
        List<OperandFact> facts = [];
        int options = args.Keyword("dependencies");
        if (Kind(options) is "list" or "tuple")
            foreach (int value in Children(options)) Add(value);
        foreach (int parameter in Children(Field(handler, "parameters")))
            Add(Field(parameter, "value"));
        return [.. facts];

        void Add(int application)
        {
            if (facts.Count >= 12 || Kind(application) != "call") return;
            var canonical = Resolve(Field(application, "function"), localModules)?.Canonical;
            if (canonical is not ("fastapi.Depends" or "fastapi.Security" or "fastapi.params.Depends" or "fastapi.params.Security")) return;
            var dependent = new PythonArguments(this, Field(application, "arguments")).Operand(0, "dependency");
            if (QualifiedName(dependent) is not {} name) return;
            facts.Add(new("route_dependency", "semantic_definition", Locate(application), canonical + ": " + name,
                ["dependency_target", "runtime_execution", "authorization_policy"]));
        }
    }
}
