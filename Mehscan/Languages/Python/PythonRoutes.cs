namespace Mehscan;

internal sealed record PythonHttpRoute(string Method, string Path, string Access, string[] Guards);

internal sealed partial class PythonDocument
{
    private readonly Dictionary<int, PythonProject.RouteObject> routeObjects = [];
    private readonly Dictionary<int, PythonProject.RouteObject> djangoRegistrations = [];
    private readonly List<RouteEntry> routeEntries = [];
    private readonly Dictionary<int, List<RouteBinding>> routedHandlers = [];
    private sealed record RouteEntry(int Site, int Template, int Reference, PythonHttpRoute[] Routes, Location[] Mounts, OperandFact[] Facts,
        int LocalHandler = -1);
    private sealed record RouteBinding(string Framework, string Template, Location Registration, PythonHttpRoute[] Routes, bool Regex, Location[] Mounts,
        string[]? DeclaredParameters, string[]? ObjectBodies);
    private static readonly HashSet<string> HttpMethods = new(StringComparer.Ordinal)
        { "get", "post", "put", "patch", "delete", "head", "options", "trace" };

    internal void IndexRouteObjects(PythonProject project)
    {
        bindingProject = project;
        var localModules = project.LocalModules;
        foreach (var (key, initializer) in initializers)
        {
            if (key.Scope != 0 || !AtModuleTop(initializer.Site)) continue;
            int node = initializer.Value;
            if (key.Name == "urlpatterns" && Kind(node) is "list" or "tuple" or "binary_operator" or "identifier")
            {
                var urlconf = new PythonProject.RouteObject(this, node, "django", false, "");
                routeObjects.Add(node, urlconf);
                IndexDjangoPatterns(node, urlconf, 8);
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
                _ when DrfRouterConstructor(canonical) || project.HasDrfRouterTypes && DrfRouterClass(Field(node, "function"), project, 8) => ("drf-router", false),
                _ => ("", false)
            };
            if (framework.Length == 0) continue;
            var args = new PythonArguments(this, Field(node, "arguments"));
            string? prefix = root ? "" : RouteSetting(args, framework == "fastapi" ? "prefix" : "url_prefix");
            routeObjects.Add(node, new(this, node, framework, root, prefix));
        }
        if (initializers.TryGetValue((0, "urlpatterns"), out var exported) && AtModuleTop(exported.Site) &&
            Kind(exported.Value) == "attribute" && Name(exported.Value, "attribute") == "urls" && !MemberWritten(exported.Value) &&
            RouteReceiver(Field(exported.Value, "object"), project) is { Framework: "drf-router" } router)
            routeObjects.TryAdd(exported.Value, router);
    }

    private void IndexDjangoPatterns(int node, PythonProject.RouteObject urlconf, int depth)
    {
        if (depth == 0) return;
        node = StableValue(node);
        if (Kind(node) == "binary_operator" && Name(node, "operator") == "+")
        {
            IndexDjangoPatterns(Field(node, "left"), urlconf, depth - 1);
            IndexDjangoPatterns(Field(node, "right"), urlconf, depth - 1);
        }
        else if (Kind(node) is "list" or "tuple")
        {
            foreach (int item in Children(node))
            {
                if (Kind(item) == "call") djangoRegistrations.TryAdd(item, urlconf);
                else if (Kind(item) == "list_splat") IndexDjangoPatterns(Children(item).FirstOrDefault(-1), urlconf, depth - 1);
            }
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
            if (djangoRegistrations.TryGetValue(call, out var urlconf))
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
        if (Resolve(function, project.LocalModules)?.Canonical is not ("django.urls.path" or "django.urls.conf.path")) return;
        var args = new PythonArguments(this, Field(call, "arguments"));
        if (String(args.Operand(0, "route")) is not {} prefix) return;
        int include = args.Operand(1, "view");
        if (!DjangoInclude(include, project)) return;
        var target = new PythonArguments(this, Field(include, "arguments")).Operand(0, "arg");
        if (Kind(target) == "attribute" && Name(target, "attribute") == "urls" && !MemberWritten(target)) target = Field(target, "object");
        var child = String(target) is {} module ? project.ExportedRouter(this, module + ".urlpatterns", 8) :
            generatedDjangoIncludes?.GetValueOrDefault(target) ?? RouteReceiver(target, project);
        if (child?.Framework is "django" or "drf-router") project.MountRouter(child, new(parent, prefix, false, Locate(call)));
    }

    private bool DjangoInclude(int node, PythonProject project) => Kind(node) == "call" &&
        Resolve(Field(node, "function"), project.LocalModules)?.Canonical is "django.urls.include" or "django.urls.conf.include";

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

    internal void IndexRouteEntries(PythonProject project)
    {
        foreach (int call in calls)
        {
            int parent = tree[call].Parent;
            int function = Field(call, "function");
            if (Kind(function) == "attribute" && Name(function, "attribute") == "register" && !MemberWritten(function))
            {
                IndexDrfRegistration(call, function, project);
                continue;
            }
            if (Kind(parent) == "decorator" && Kind(function) == "attribute" && !MemberWritten(function))
            {
                string method = Name(function, "attribute");
                if ((HttpMethods.Contains(method) || method is "route" or "api_route") &&
                    RouteReceiver(Field(function, "object"), project) is {} router &&
                    (method != "route" || router.Framework == "flask") && (method != "api_route" || router.Framework == "fastapi"))
                    AddDecorator(call, parent, method, router);
            }
            else if (djangoRegistrations.TryGetValue(call, out var urlconf) &&
                Resolve(function, project.LocalModules)?.Canonical is ("django.urls.path" or "django.urls.re_path" or
                    "django.urls.conf.path" or "django.urls.conf.re_path") and var constructor)
            {
                var args = new PythonArguments(this, Field(call, "arguments"));
                int path = args.Operand(0, "route"), handler = args.Operand(1, "view");
                if (RoutePattern(path) is not {} pattern || handler < 0 || !Valid(call)) continue;
                if (DjangoInclude(handler, project))
                {
                    routeEntries.Add(new(call, path, handler, [], [], []));
                    continue;
                }
                if (
                    (Kind(handler) is not ("identifier" or "attribute") &&
                     (Kind(handler) != "call" || Name(Field(handler, "function"), "attribute") != "as_view"))) continue;
                var site = Locate(call);
                var bases = project.Bases(urlconf, site);
                var mounts = bases.SelectMany(item => item.Sites).Distinct().ToArray();
                var callbacks = DjangoCallbacks(handler, project);
                PythonHttpRoute[] routes = callbacks.Length == 0
                    ? DjangoRoutes(bases, pattern, ["ANY"], "unknown", [])
                    : [.. callbacks.SelectMany(callback =>
                    {
                        var concrete = DjangoRoutes(bases, pattern, callback.Methods, callback.Access, callback.Guards);
                        callback.Target.Document.RegisterHandler(callback.Target.Node, callback.Framework, pattern, site, concrete, mounts,
                            constructor.EndsWith(".re_path", StringComparison.Ordinal));
                        return concrete;
                    }).DistinctBy(route => (route.Method, route.Path, route.Access))];
                routeEntries.Add(new(call, path, handler, routes, mounts, [.. callbacks.SelectMany(callback => callback.Facts).Distinct()]));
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
            (string Access, string[] Guards, OperandFact[] Facts) policy = router.Framework == "flask"
                ? DjangoDecorators(handler, project.LocalModules) : ("unknown", [], []);
            var routes = bases.SelectMany(prefix => verbs.Select(verb =>
                new PythonHttpRoute(verb, PythonProject.Join(prefix.Prefix, literal), policy.Access, policy.Guards)))
                .DistinctBy(route => (route.Method, route.Path)).ToArray();
            var sites = bases.SelectMany(item => item.Sites).Distinct().ToArray();
            var facts = router.Framework == "fastapi" ? FastApiDependencies(handler, args, project.LocalModules) : policy.Facts;
            if (!Valid(decorator)) return;
            routeEntries.Add(new(decorator, path, Field(handler, "name"), routes, sites, facts, handler));
            RegisterHandler(handler, router.Framework, literal, Locate(decorator), routes, sites);
        }
    }

    private string? RoutePattern(int node)
    {
        if (String(node) is {} plain) return plain.Length <= 1024 ? plain : null;
        if (Kind(node) != "string") return null;
        string raw = Text(node);
        return raw.Length is >= 3 and <= 1027 && raw[0] is 'r' or 'R' && raw[1] is '\'' or '"' && raw[^1] == raw[1]
            ? raw[2..^1] : null;
    }

    private static PythonHttpRoute[] DjangoRoutes(PythonProject.RouteBase[] bases, string pattern, string[] methods, string access, string[] guards) =>
        [.. bases.SelectMany(prefix => methods.Select(method =>
            new PythonHttpRoute(method, PythonProject.Join("/", PythonProject.Join(prefix.Prefix, pattern)), access, guards)))
            .DistinctBy(route => (route.Method, route.Path))];

    private void RegisterHandler(int handler, string framework, string template, Location registration, PythonHttpRoute[] routes,
        Location[] mounts, bool regex = false, string[]? declaredParameters = null, string[]? objectBodies = null)
    {
        if (!Valid(handler)) return;
        if (!routedHandlers.TryGetValue(handler, out var registrations)) routedHandlers[handler] = registrations = [];
        if (registrations.Count < 16) registrations.Add(new(framework, template, registration, routes, regex, mounts, declaredParameters, objectBodies));
    }

    private void AddRoutes(RuleDefinition rule, List<PythonEvidence> output)
    {
        foreach (var entry in routeEntries)
        {
            Dictionary<string, int> operands = new(StringComparer.Ordinal) { ["route"] = entry.Template, ["handler"] = entry.Reference };
            OperandFact[] facts = [.. entry.Mounts.Select(location => new OperandFact("route_registration", "semantic_definition", location,
                "framework router mount", ["runtime_registration", "authorization_policy"])), .. entry.Facts];
            var evidence = Observe(rule, entry.Site, Locate(entry.Site), operands, rule.Tags, facts.Length == 0 ? null : facts, null);
            output.Add(evidence with
            {
                EnclosingSymbol = Text(entry.Reference),
                Context = evidence.Context with { HttpRoutes = entry.Routes.Length == 0 ? null : entry.Routes }
            });
            if (mutations != null && entry.LocalHandler >= 0 && Valid(entry.LocalHandler) && entry.Routes.Any(IsMutationRoute))
                mutations.Registrations.Add(new(entry.LocalHandler, entry.Site, entry.Template, Locate(entry.Site), entry.Routes, entry.Mounts));
        }
    }

    private static bool IsMutationRoute(PythonHttpRoute route) => route.Method is "POST" or "PUT" or "PATCH" or "DELETE";

    private string[] Methods(PythonArguments args)
    {
        if (!args.HasKeyword("methods")) return args.OpaqueKeywords ? [] : ["GET"];
        return ExplicitMethods(args.Keyword("methods"));
    }

    private string[] ExplicitMethods(int node)
    {
        if (Kind(node) is not ("list" or "tuple" or "set")) return [];
        var verbs = Children(node).Select(item => String(item)?.ToLowerInvariant()).ToArray();
        return verbs.All(verb => verb != null && HttpMethods.Contains(verb)) ? verbs.Select(verb => verb!.ToUpperInvariant()).Distinct().ToArray() : [];
    }
}
