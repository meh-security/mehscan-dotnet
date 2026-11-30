namespace Mehscan;

internal sealed record PythonHttpRoute(string Method, string Path, string Access, string[] Guards);

internal sealed partial class PythonDocument
{
    private readonly Dictionary<int, PythonProject.RouteObject> routeObjects = [];
    private static readonly HashSet<string> HttpMethods = new(StringComparer.Ordinal)
        { "get", "post", "put", "patch", "delete", "head", "options", "trace" };

    internal void IndexRouteObjects(IReadOnlySet<string> localModules)
    {
        foreach (var (key, initializer) in initializers)
        {
            if (key.Scope != 0 || !AtModuleTop(initializer.Site)) continue;
            int node = initializer.Value;
            if (key.Name == "urlpatterns" && Kind(node) is "list" or "tuple")
            {
                routeObjects.Add(node, new(this, node, "django", false, ""));
                continue;
            }
            if (Kind(node) != "call") continue;
            var canonical = Resolve(Field(node, "function"), localModules)?.Canonical;
            var (framework, root) = canonical switch
            {
                "fastapi.FastAPI" or "fastapi.applications.FastAPI" => ("fastapi", true),
                "fastapi.APIRouter" or "fastapi.routing.APIRouter" => ("fastapi", false),
                "flask.Flask" or "flask.app.Flask" => ("flask", true),
                "flask.Blueprint" or "flask.blueprints.Blueprint" => ("flask", false),
                _ => ("", false)
            };
            if (framework.Length == 0) continue;
            var args = new PythonArguments(this, Field(node, "arguments"));
            string? prefix = root ? "" : RouteSetting(args, framework == "fastapi" ? "prefix" : "url_prefix");
            routeObjects.Add(node, new(this, node, framework, root, prefix));
        }
    }

    private bool AtModuleTop(int node) => scopes[node] == 0 && Kind(tree[node].Parent) == "expression_statement" &&
        tree[tree[node].Parent].Parent == 0;

    internal void IndexRouteMounts(PythonProject project)
    {
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            if (!Valid(call) || MemberWritten(function)) continue;
            if (routeObjects.TryGetValue(tree[call].Parent, out var urlconf) && urlconf.Framework == "django")
            {
                IndexDjangoMount(call, function, urlconf, project);
                continue;
            }
            if (Kind(function) != "attribute" || !AtModuleTop(call)) continue;
            string method = Name(function, "attribute");
            if (method is not ("include_router" or "register_blueprint")) continue;
            if (RouteReceiver(Field(function, "object"), project) is not {} parent) continue;
            bool flask = method == "register_blueprint";
            if (parent.Framework != (flask ? "flask" : "fastapi")) continue;
            var args = new PythonArguments(this, Field(call, "arguments"));
            if (RouteReceiver(args.Operand(0, flask ? "blueprint" : "router"), project) is not { Root: false } child ||
                child.Framework != parent.Framework) continue;
            string option = flask ? "url_prefix" : "prefix";
            project.MountRouter(child, new(parent, RouteSetting(args, option), flask && args.HasKeyword(option), Locate(call)));
        }
    }

    private void IndexDjangoMount(int call, int function, PythonProject.RouteObject parent, PythonProject project)
    {
        if (Resolve(function, project.LocalModules)?.Canonical != "django.urls.path") return;
        var args = new PythonArguments(this, Field(call, "arguments"));
        if (String(args.Operand(0, "route")) is not {} prefix) return;
        int include = args.Operand(1, "view");
        if (Kind(include) != "call" || Resolve(Field(include, "function"), project.LocalModules)?.Canonical != "django.urls.include") return;
        var target = new PythonArguments(this, Field(include, "arguments")).Operand(0, "arg");
        var child = String(target) is {} module ? project.ExportedRouter(this, module + ".urlpatterns", 8) : RouteReceiver(target, project);
        if (child?.Framework == "django") project.MountRouter(child, new(parent, prefix, false, Locate(call)));
    }

    private string? RouteSetting(PythonArguments args, string name)
    {
        if (args.Keyword(name) is int node and >= 0) return String(node);
        return args.HasKeyword(name) || args.OpaqueKeywords ? null : "";
    }

    private PythonProject.RouteObject? RouteReceiver(int node, PythonProject project)
    {
        if (Initializer(node) is int value and >= 0 && routeObjects.TryGetValue(value, out var route)) return route;
        if (node < 0) return null;
        return Resolve(node, project.LocalModules, allowProject: true) is {} imported
            ? project.ExportedRouter(this, imported.Canonical, 8) : null;
    }

    internal PythonProject.RouteObject? RouteExport(string name, PythonProject project, int depth)
    {
        var key = (0, name);
        if (wildcardImports.Contains(0)) return null;
        if (initializers.TryGetValue(key, out var initializer) && AtModuleTop(initializer.Site))
            return routeObjects.GetValueOrDefault(initializer.Value);
        return names.GetValueOrDefault(key) is {} imported ? project.ExportedRouter(this, imported.Canonical, depth) : null;
    }

    private string? String(int node) => Literal(node).Value is StringLiteral value ? value.Value : null;

    private void AddRoutes(RuleDefinition rule, PythonProject project, List<PythonEvidence> output)
    {
        foreach (int call in calls)
        {
            int parent = tree[call].Parent;
            int function = Field(call, "function");
            if (Kind(parent) == "decorator" && Kind(function) == "attribute" && !MemberWritten(function))
            {
                string method = Name(function, "attribute");
                if ((HttpMethods.Contains(method) || method is "route" or "api_route") &&
                    RouteReceiver(Field(function, "object"), project) is {} router &&
                    (method != "route" || router.Framework == "flask") && (method != "api_route" || router.Framework == "fastapi"))
                    AddDecorator(call, parent, method, router);
            }
            else if (routeObjects.TryGetValue(parent, out var urlconf) && urlconf.Framework == "django" &&
                Resolve(function, project.LocalModules)?.Canonical is ("django.urls.path" or "django.urls.re_path") and var djangoRoute)
            {
                var args = new PythonArguments(this, Field(call, "arguments"));
                int path = args.Operand(0, "route"), handler = args.Operand(1, "view");
                if (String(path) is not {} pattern || handler < 0 ||
                    (Kind(handler) is not ("identifier" or "attribute") &&
                     (Kind(handler) != "call" || Name(Field(handler, "function"), "attribute") != "as_view"))) continue;
                var bases = project.Bases(urlconf, Locate(call));
                var policy = DjangoPolicy(handler, project);
                PythonHttpRoute[] routes = djangoRoute == "django.urls.path" ? [.. bases
                    .Select(prefix => new PythonHttpRoute("ANY", PythonProject.Join("/", PythonProject.Join(prefix.Prefix, pattern)), policy.Access, policy.Guards))
                    .DistinctBy(route => route.Path)] : [];
                Add(call, path, handler, routes, bases.SelectMany(item => item.Sites).Distinct().ToArray(), policy.Facts);
            }
        }

        void AddDecorator(int call, int decorator, string method, PythonProject.RouteObject router)
        {
            int handler = Field(tree[decorator].Parent, "definition");
            if (Kind(handler) != "function_definition") return;
            var args = new PythonArguments(this, Field(call, "arguments"));
            int path = args.Operand(0, router.Framework == "flask" ? "rule" : "path");
            if (String(path) is not { } literal || literal.Length > 1024 ||
                (literal.Length > 0 && !literal.StartsWith('/'))) return;
            string[] verbs = method is "route" or "api_route" ? Methods(args) : [method.ToUpperInvariant()];
            var bases = project.Bases(router, Locate(decorator));
            var routes = bases.SelectMany(prefix => verbs.Select(verb =>
                new PythonHttpRoute(verb, PythonProject.Join(prefix.Prefix, literal), "unknown", [])))
                .DistinctBy(route => (route.Method, route.Path)).ToArray();
            var sites = bases.SelectMany(item => item.Sites).Distinct().ToArray();
            var facts = router.Framework == "fastapi" ? FastApiDependencies(handler, args, project.LocalModules) : [];
            Add(decorator, path, Field(handler, "name"), routes, sites, facts);
            if (mutations != null && Valid(handler) && routes.Any(route => route.Method is "POST" or "PUT" or "PATCH" or "DELETE"))
                mutations.Registrations.Add(new(handler, decorator, path, routes, sites));
        }

        void Add(int site, int path, int handler, PythonHttpRoute[] routes, Location[] mounts, OperandFact[] additional)
        {
            if (!Valid(site)) return;
            var at = Locate(site);
            Dictionary<string, int> operands = new(StringComparer.Ordinal) { ["route"] = path, ["handler"] = handler };
            OperandFact[] facts = [.. mounts.Select(location => new OperandFact("route_registration", "semantic_definition", location,
                "framework router mount", ["runtime_registration", "authorization_policy"])), .. additional];
            var evidence = Observe(rule, site, at, operands, rule.Tags, facts.Length == 0 ? null : facts, null);
            output.Add(evidence with
            {
                EnclosingSymbol = Text(handler),
                Context = evidence.Context with { HttpRoutes = routes.Length == 0 ? null : routes }
            });
        }
    }

    private string[] Methods(PythonArguments args)
    {
        if (!args.HasKeyword("methods")) return args.OpaqueKeywords ? [] : ["GET"];
        int node = args.Keyword("methods");
        if (Kind(node) is not ("list" or "tuple" or "set")) return [];
        var verbs = Children(node).Select(item => String(item)?.ToLowerInvariant()).ToArray();
        return verbs.All(verb => verb != null && HttpMethods.Contains(verb)) ? verbs.Select(verb => verb!.ToUpperInvariant()).Distinct().ToArray() : [];
    }
}
