namespace Mehscan;

internal sealed record PhpHttpRoute(string Method, string Path, string Access, string[] Guards);

internal sealed partial class PhpDocument
{
    private sealed record RouteBinding(PhpHttpRoute Route, OperandFact[] Facts);
    private readonly Dictionary<int, List<RouteBinding>> routes = [];
    internal static readonly RuleDefinition FrameworkEntry = new("php-framework-handler-entrypoint", "entrypoint",
        "http_request_handling", "high", 1, [], ["php", "bound-route"], []);

    private string ClassName(int type) => Qualified(namespaces[type].Name, FieldText(type, "name")).ToLowerInvariant();

    private string? BaseType(int type)
    {
        int bases = Children(type).FirstOrDefault(node => Kind(node) == "base_clause", -1);
        return Resolve(First(bases), function: false, allowOwned: true);
    }

    private bool DerivesFrom(string candidate, string framework, int depth)
    {
        for (int level = 0; level <= depth; level++)
        {
            if (candidate == framework) return !project.IsClass(framework);
            if (project.Declaration(candidate, false) is not {} type || type.Document.BaseType(type.Node) is not {} parent) return false;
            candidate = parent;
        }
        return false;
    }

    private Reference? OwnedMethod(string type, string method, int ancestors)
    {
        for (int depth = 0; depth <= ancestors; depth++)
        {
            if (project.Declaration(type, false) is not {} declaration) return null;
            var doc = declaration.Document;
            var methods = doc.ProviderMethods(declaration.Node, method);
            if (methods is [var found] && doc.Valid(found)) return new(doc, found);
            if (methods.Length != 0 || doc.BaseType(declaration.Node) is not {} parent) return null;
            type = parent;
        }
        return null;
    }

    internal void IndexRoutes()
    {
        foreach (int call in calls)
        {
            if (Kind(call) is not ("scoped_call_expression" or "member_call_expression")) continue;
            string method = FieldText(call, "name").ToLowerInvariant();
            if (method is not ("get" or "post" or "patch" or "put" or "delete" or "options" or "any" or "match")) continue;
            if (RouteChain(call) is not {} chain || Arguments(call) is not {} arguments || !Valid(call)) continue;
            int offset = method == "match" ? 1 : 0;
            if (arguments.Length < 2 + offset || StringValue(arguments[offset]) is not { Length: <= 1024 } pattern ||
                RouteHandler(arguments[offset + 1]) is not {} target) continue;
            string[] verbs = method == "match" ? MiddlewareNames(arguments[0], out _) : [method];
            var settings = AppliedRouteSettings(call, chain);
            foreach (var baseSettings in project.RouteBases(Path).Take(12))
            {
                var effective = baseSettings.Then(settings);
                var (access, guards, facts) = project.Middleware.Resolve(project, effective);
                var registration = new OperandFact("route_registration", "semantic_definition", Locate(call), "Laravel route registration",
                    ["runtime_registration", "authorization_policy"]);
                foreach (string verb in verbs)
                    if (verb.ToLowerInvariant() is "get" or "post" or "patch" or "put" or "delete" or "options" or "head" or "any")
                        target.Document.AddRoute(target.Node, new(new(verb.ToUpperInvariant(), "/" + PhpRouteSettings.Join(effective.Prefix, pattern), access, guards),
                            [registration, .. facts]));
            }
        }
    }

    private Reference? RouteHandler(int callback)
    {
        if (Kind(callback) is "anonymous_function" or "arrow_function") return new(this, callback);
        if (Kind(callback) == "class_constant_access_expression" && Children(callback).ToArray() is [var invokable, var constant] &&
            Text(constant).Equals("class", StringComparison.OrdinalIgnoreCase) && Resolve(invokable, false, allowOwned: true) is {} invokableClass)
            return OwnedMethod(invokableClass, "__invoke", ancestors: 6);
        if (Kind(callback) != "array_creation_expression" || Children(callback).ToArray() is not [var first, var second] ||
            Children(first).ToArray() is not [var type] || Children(second).ToArray() is not [var method] ||
            StringValue(method) is not {} name || Kind(type) != "class_constant_access_expression" ||
            Children(type).ToArray() is not [var owner, var member] || !Text(member).Equals("class", StringComparison.OrdinalIgnoreCase) ||
            Resolve(owner, function: false, allowOwned: true) is not {} canonical) return null;
        return OwnedMethod(canonical, name, ancestors: 6);
    }

    private void AddRoute(int handler, RouteBinding binding)
    {
        if (!routes.TryGetValue(handler, out var found)) routes[handler] = found = [];
        if (found.Count < 32 && !found.Any(row => row.Route.Method == binding.Route.Method && row.Route.Path == binding.Route.Path &&
            row.Route.Access == binding.Route.Access)) found.Add(binding);
    }

    private void CollectRouteEntries()
    {
        foreach (var (handler, bindings) in routes)
        {
            int name = Field(handler, "name");
            int anchor = name >= 0 ? name : handler;
            Emit(FrameworkEntry.Id, anchor, new() { ["handler"] = anchor },
                tags: [.. bindings.SelectMany(binding => binding.Facts).Where(fact => fact.Role == "route_registration")
                    .Select(fact => fact.Value.StartsWith("Symfony", StringComparison.Ordinal) ? "symfony" : "laravel").Distinct()],
                facts: [.. bindings.SelectMany(binding => binding.Facts).Distinct().Take(32)], routeOwner: handler);
            CollectSymfonyWrite(handler, bindings);
        }
    }

    private string? FrameworkInput(int node, out int capture)
    {
        capture = -1;
        int owner = Scope(node);
        if (Kind(node) is not ("variable_name" or "member_call_expression") || EffectiveRoutes(owner) == null) return null;
        if (Kind(node) == "variable_name" && routes.TryGetValue(owner, out var registrations) && !LastWrite(node, node).Found &&
            Parameter(owner, Text(node), out _) is >= 0 and var parameter && node >= tree[parameter].Next && !IsWriteTarget(node))
        {
            if (registrations.Any(registration => RouteParameter(registration, Text(node))))
            {
                capture = node;
                return "php-http-request-data";
            }
        }
        if (Kind(node) != "member_call_expression" || FieldText(node, "name") is not
            ("input" or "query" or "post" or "get" or "route" or "cookie" or "header" or "file" or "all" or "only" or "except" or "validated" or "safe") ||
            Arguments(node) is not {} args) return null;
        int receiver = Field(node, "object");
        if (!RouteRequest(receiver, node, 6) && !(FieldText(node, "name") == "get" && SymfonyRequestBag(receiver, node))) return null;
        capture = args.Length == 0 ? node : args[0];
        return "php-http-request-data";
    }

    private static bool RouteParameter(RouteBinding binding, string variable)
    {
        string parameter = "{" + variable.TrimStart('$');
        return binding.Route.Path.Contains(parameter + "}", StringComparison.Ordinal) ||
            binding.Route.Path.Contains(parameter + ":", StringComparison.Ordinal) ||
            binding.Route.Path.Contains(parameter + "?}", StringComparison.Ordinal);
    }
}
