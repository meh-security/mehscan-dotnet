namespace Mehscan;

internal sealed partial class PythonDocument
{
    private sealed record DrfAction(string Method, int Handler, string Suffix, bool Detail, int PermissionClasses = -1);

    internal bool UsesDrfRouter => names.Values.Any(import => import?.Canonical is "rest_framework.routers" or
        "rest_framework.routers.SimpleRouter" or "rest_framework.routers.DefaultRouter" or "rest_framework");

    private static bool DrfRouterConstructor(string? canonical) => canonical is
        "rest_framework.routers.SimpleRouter" or "rest_framework.routers.DefaultRouter";

    private bool DrfRouterClass(int name, PythonProject project, int depth)
    {
        if (depth <= 0 || OwnedClass(name, project) is not {} owned) return false;
        var (doc, owner) = owned;
        if (doc.HasDecorator(owner) || doc.names.ContainsKey((owner, "register")) || doc.names.ContainsKey((owner, "get_urls")) ||
            doc.names.ContainsKey((owner, "get_routes")) || doc.names.ContainsKey((owner, "routes")) ||
            doc.names.ContainsKey((owner, "__init__"))) return false;
        return doc.Children(doc.Field(owner, "superclasses")).ToArray() is [var basis] &&
            (DrfRouterConstructor(doc.Resolve(basis, project.LocalModules)?.Canonical) || doc.DrfRouterClass(basis, project, depth - 1));
    }

    private bool DrfViewSet(int owner, PythonProject project, int depth)
    {
        if (depth <= 0 || HasDecorator(owner) || names.ContainsKey((owner, "as_view")) || names.ContainsKey((owner, "dispatch")) ||
            names.ContainsKey((owner, "initialize_request"))) return false;
        foreach (int basis in Children(Field(owner, "superclasses")))
        {
            if (Resolve(basis, project.LocalModules)?.Canonical is "rest_framework.viewsets.ModelViewSet" or
                "rest_framework.viewsets.ReadOnlyModelViewSet" or "rest_framework.viewsets.GenericViewSet" or "rest_framework.viewsets.ViewSet") return true;
            if (OwnedClass(basis, project) is {} parent && parent.Document.DrfViewSet(parent.Class, project, depth - 1)) return true;
        }
        return false;
    }

    private void IndexDrfRegistration(int call, int function, PythonProject project)
    {
        if (!AtModuleTop(call) || !Valid(call) || RouteReceiver(Field(function, "object"), project) is not { Framework: "drf-router" } router)
            return;
        var args = Args(call);
        int prefix = args.Operand(0, "prefix"), viewset = args.Operand(1, "viewset");
        if (!args.FixedPositionalCount || args.OpaqueKeywords || String(prefix) is not { Length: > 0 and <= 256 } literal ||
            OwnedClass(viewset, project) is not {} typed || !typed.Document.DrfViewSet(typed.Class, project, 8)) return;
        int option = router.Document.Args(router.Node).Keyword("trailing_slash");
        if (option >= 0 && router.Document.Kind(router.Document.StableValue(option)) is not ("true" or "false")) return;
        bool slash = option < 0 || router.Document.Kind(router.Document.StableValue(option)) == "true";
        var site = Locate(call);
        var bases = project.Bases(router, site);
        var mounts = bases.SelectMany(item => item.Sites).Distinct().ToArray();
        var doc = typed.Document;
        string? lookup = doc.ViewSetLookup(typed.Class, project, 8);
        List<PythonHttpRoute> routes = [];
        List<OperandFact> facts = [];
        foreach (var action in doc.DrfActions(typed.Class, project.LocalModules))
        {
            if (action.Detail && lookup == null) continue;
            var callback = doc.DjangoCallbackFor(new(doc, action.Handler), project.LocalModules, action.Method, typed.Class, "drf-class");
            if (action.PermissionClasses >= 0)
            {
                var permissions = doc.PermissionClasses(action.PermissionClasses, project.LocalModules);
                callback = callback with { Access = permissions.Access, Guards = permissions.Guards,
                    Facts = [.. callback.Facts, new("route_guard", "semantic_definition", doc.Locate(action.PermissionClasses), "DRF action permission policy", ["runtime_policy"])] };
            }
            string path = literal.Trim('/');
            if (action.Detail) path = PythonProject.Join(path, "<" + lookup + ">");
            path = PythonProject.Join(path, action.Suffix);
            if (slash) path = path.TrimEnd('/') + "/";
            var concrete = DjangoRoutes(bases, path, callback.Methods, callback.Access, callback.Guards);
            routes.AddRange(concrete);
            facts.AddRange(callback.Facts);
            doc.RegisterHandler(action.Handler, "drf-class", path, site, concrete, mounts);
        }
        routeEntries.Add(new(call, prefix, viewset, [.. routes.DistinctBy(route => (route.Method, route.Path, route.Access))], mounts, [.. facts.Distinct()]));
    }

    private string? ViewSetLookup(int owner, PythonProject project, int depth)
    {
        foreach (string field in new[] { "lookup_url_kwarg", "lookup_field" })
        {
            int value = MetaAssignment(owner, field);
            if (value < 0)
            {
                if (names.ContainsKey((owner, field))) return null;
                continue;
            }
            if (Kind(value) == "none") continue;
            return String(StableValue(value)) is { } name && Identifier(name) ? name : null;
        }
        if (depth <= 0 || Children(Field(owner, "superclasses")).ToArray() is not [var basis]) return null;
        if (Resolve(basis, project.LocalModules)?.Canonical is "rest_framework.viewsets.ModelViewSet" or
            "rest_framework.viewsets.ReadOnlyModelViewSet" or "rest_framework.viewsets.GenericViewSet" or "rest_framework.viewsets.ViewSet") return "pk";
        return OwnedClass(basis, project) is {} parent ? parent.Document.ViewSetLookup(parent.Class, project, depth - 1) : null;
    }

    private IEnumerable<DrfAction> DrfActions(int owner, IReadOnlySet<string> modules)
    {
        foreach (var (key, handler) in classMethods)
        {
            if (key.Class != owner || handler < 0) continue;
            var standard = key.Name switch
            {
                "list" => ("GET", false),
                "create" => ("POST", false),
                "retrieve" => ("GET", true),
                "update" => ("PUT", true),
                "partial_update" => ("PATCH", true),
                "destroy" => ("DELETE", true),
                _ => ((string?)null, false)
            };
            if (standard.Item1 is {} verb) yield return new(verb, handler, "", standard.Item2);
            foreach (int decorator in Decorators(handler))
            {
                var (canonical, value) = DecoratorIdentity(decorator, modules);
                if (canonical != "rest_framework.decorators.action" || Kind(value) != "call") continue;
                var args = Args(value);
                int detail = args.Keyword("detail"), url = args.Keyword("url_path");
                if (Kind(detail) is not ("true" or "false") || args.OpaqueKeywords) continue;
                string? suffix = url >= 0 ? String(url) : key.Name;
                if (suffix == null || suffix.Length == 0 || !suffix.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')) continue;
                string[] methods = args.HasKeyword("methods") ? ExplicitMethods(args.Keyword("methods")) : ["GET"];
                foreach (string method in methods) yield return new(method, handler, suffix, Kind(detail) == "true", args.Keyword("permission_classes"));
            }
        }
    }
}
