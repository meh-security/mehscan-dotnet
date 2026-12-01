namespace Mehscan;

internal sealed partial class PythonDocument
{
    private Dictionary<int, PythonProject.RouteObject?>? djangoFactories;
    private Dictionary<int, PythonProject.RouteObject>? generatedDjangoIncludes;

    internal void IndexDjangoRouteFactories(PythonProject project)
    {
        if (djangoRegistrations.Count == 0) return;
        foreach (int registration in djangoRegistrations.Keys.ToArray())
            IndexGeneratedDjangoInclude(registration, project, 6);
    }

    private void IndexGeneratedDjangoInclude(int registration, PythonProject project, int depth)
    {
        if (depth == 0 || Resolve(Field(registration, "function"), project.LocalModules)?.Canonical is not
            ("django.urls.path" or "django.urls.conf.path")) return;
        int include = Args(registration).Operand(1, "view");
        if (!DjangoInclude(include, project)) return;
        int call = Args(include).Operand(0, "arg");
        if (Kind(call) != "call" || !Valid(call)) return;
        int function = Field(call, "function");
        if (CallableTarget(function, project, Resolve(function, project.LocalModules, allowProject: true)) is not {} factory) return;
        var args = Args(call);
        if (!args.FixedPositionalCount || args.OpaqueKeywords || args.PositionalCount != 0 || args.KeywordNames.Any()) return;
        if (factory.Document.GeneratedDjangoUrlconf(factory.Node, project, depth - 1) is {} route)
            (generatedDjangoIncludes ??= [])[call] = route;
    }

    private PythonProject.RouteObject? GeneratedDjangoUrlconf(int factory, PythonProject project, int depth)
    {
        if (djangoFactories?.TryGetValue(factory, out var existing) == true) return existing;
        (djangoFactories ??= [])[factory] = null;
        if (!PlainForwarder(factory) || !SynchronousFunction(factory) || Signature(factory) is not { Length: 0 }) return null;
        int body = Field(factory, "body");
        var statements = Children(body).Take(3).ToArray();
        int terminal = statements switch
        {
            [var only] => only,
            [var docstring, var result] when Kind(docstring) == "expression_statement" &&
                String(Children(docstring).FirstOrDefault(-1)) != null => result,
            _ => -1
        };
        if (Kind(terminal) != "return_statement" || Children(terminal).ToArray() is not [var patterns] ||
            Kind(patterns) is not ("list" or "tuple") || !Valid(patterns)) return null;
        var route = new PythonProject.RouteObject(this, patterns, "django", false, "");
        IndexDjangoPatterns(patterns, route, 8);
        foreach (int item in djangoRegistrations.Where(pair => pair.Value == route).Select(pair => pair.Key).ToArray())
            IndexGeneratedDjangoInclude(item, project, depth);
        return djangoFactories[factory] = route;
    }
}
