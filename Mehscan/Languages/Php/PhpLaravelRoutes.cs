namespace Mehscan;

internal sealed record PhpRouteSettings(string Prefix, string[] Middleware, string[] Exclusions, bool Unresolved,
    PhpDocument.Reference[] Sources)
{
    internal static readonly PhpRouteSettings Empty = new("", [], [], false, []);

    internal PhpRouteSettings Then(PhpRouteSettings next)
    {
        if (next == Empty) return this;
        if (this == Empty) return next;
        return new(Join(Prefix, next.Prefix), [.. Middleware, .. next.Middleware], [.. Exclusions, .. next.Exclusions],
            Unresolved || next.Unresolved, [.. Sources, .. next.Sources]);
    }

    internal static string Join(string outer, string inner) =>
        outer.Length == 0 ? inner.Trim('/') : inner.Trim('/').Length == 0 ? outer : outer + "/" + inner.Trim('/');
}

internal sealed partial class PhpDocument
{
    private const string RouteFacade = "illuminate\\support\\facades\\route";
    internal const string RouteSettingsRole = "php_route_settings";
    internal const string MiddlewareDefinitionRole = "php_middleware_definition";

    private bool IsRouteFacade(int call) => Kind(call) == "scoped_call_expression" &&
        Resolve(Field(call, "scope"), false) == RouteFacade;

    private List<int>? RouteChain(int call)
    {
        var chain = new List<int>();
        int node = call;
        while (Kind(node) == "member_call_expression" && Kind(Field(node, "name")) == "name" && chain.Count < 16)
        {
            chain.Add(node);
            node = Unwrap(Field(node, "object"));
        }
        if (!IsRouteFacade(node)) return null;
        chain.Add(node);
        chain.Reverse();
        for (int i = 0; i < chain.Count - 1; i++)
            if (FieldText(chain[i], "name").ToLowerInvariant() is not ("prefix" or "middleware" or "withoutmiddleware" or
                "domain" or "as" or "name" or "where" or "scopebindings" or "withoutscopedbindings" or "controller" or "namespace"))
                return null;
        return chain;
    }

    private bool RouteGroup(int call, out int closure, out PhpRouteSettings settings)
    {
        closure = -1;
        settings = PhpRouteSettings.Empty;
        if (!FieldText(call, "name").Equals("group", StringComparison.OrdinalIgnoreCase) ||
            !Valid(call) || Arguments(call) is not { Length: 1 or 2 } args ||
            Kind(args[^1]) != "anonymous_function" || RouteChain(call) is not {} chain) return false;
        closure = args[^1];
        settings = ChainSettings(chain);
        if (args.Length == 2) settings = settings.Then(GroupSettings(args[0]));
        return true;
    }

    private PhpRouteSettings EnclosingRouteGroups(int call)
    {
        List<PhpRouteSettings> stack = [];
        for (int scope = Scope(call); Kind(scope) == "anonymous_function"; scope = Scope(scope))
        {
            int group = Parent(Parent(Parent(scope)));
            if (!RouteGroup(group, out int closure, out var settings) || closure != scope) break;
            if (stack.Count == 8)
            {
                stack.Add(PhpRouteSettings.Empty with { Unresolved = true });
                break;
            }
            stack.Add(settings);
        }
        var result = PhpRouteSettings.Empty;
        for (int i = stack.Count - 1; i >= 0; i--) result = result.Then(stack[i]);
        return result;
    }

    private PhpRouteSettings AppliedRouteSettings(int call, List<int> chain)
    {
        int end = call;
        while (chain.Count < 16 && Kind(Parent(end)) == "member_call_expression" && Field(Parent(end), "object") == end)
        {
            end = Parent(end);
            chain.Add(end);
        }
        var result = EnclosingRouteGroups(call).Then(ChainSettings(chain));
        if (Kind(Parent(end)) == "member_call_expression" && Field(Parent(end), "object") == end)
            return result with { Unresolved = true };
        return result;
    }

    private PhpRouteSettings ChainSettings(IEnumerable<int> chain)
    {
        var result = PhpRouteSettings.Empty;
        foreach (int node in chain)
        {
            string method = FieldText(node, "name").ToLowerInvariant();
            if (method is not ("prefix" or "middleware" or "withoutmiddleware")) continue;
            int arg = Arguments(node) is [var value] ? value : -1;
            result = result.Then(Setting(method, arg, node));
        }
        return result;
    }

    private PhpRouteSettings GroupSettings(int options)
    {
        var result = PhpRouteSettings.Empty;
        if (Kind(Unwrap(options)) != "array_creation_expression")
            return new("", [], [], true, [new(this, options)]);
        foreach (int item in Children(Unwrap(options)))
        {
            if (Kind(item) != "array_element_initializer" || Children(item).ToArray() is not [var key, var value] ||
                StringValue(key) is not {} option)
            {
                result = result.Then(new("", [], [], true, [new(this, item)]));
                continue;
            }
            if (option is "middleware" or "prefix" or "withoutMiddleware" or "excluded_middleware")
                result = result.Then(Setting(option == "excluded_middleware" ? "withoutmiddleware" : option.ToLowerInvariant(), value, item));
        }
        return result;
    }

    private PhpRouteSettings Setting(string key, int value, int site)
    {
        Reference[] source = [new(this, value >= 0 ? value : site)];
        if (key == "prefix")
            return Literal(value).Value is StringLiteral prefix ?
                new(prefix.Value.Trim('/'), [], [], false, source) : new("", [], [], true, source);
        string[] names = MiddlewareNames(value, out bool complete);
        return key == "middleware" ? new("", names, [], !complete, source) : new("", [], names, !complete, source);
    }

    private string[] MiddlewareNames(int expression, out bool complete)
    {
        int value = Unwrap(expression);
        if (Kind(value) != "array_creation_expression")
        {
            string? name = MiddlewareName(value);
            complete = name != null;
            return name == null ? [] : [name];
        }
        complete = true;
        List<string> names = [];
        foreach (int item in Children(value))
        {
            if (Kind(item) == "array_element_initializer" && Children(item).ToArray() is [var element] &&
                MiddlewareName(element) is {} name) names.Add(name);
            else complete = false;
        }
        return [.. names];
    }

    private string? MiddlewareName(int expression)
    {
        if (Literal(expression).Value is StringLiteral { Value.Length: > 0 } literal) return literal.Value;
        int value = Unwrap(expression);
        if (Kind(value) == "class_constant_access_expression" && Children(value).ToArray() is [var type, var member] &&
            Text(member).Equals("class", StringComparison.OrdinalIgnoreCase))
            return Resolve(type, false, true);
        if (Kind(value) == "binary_expression" && FieldText(value, "operator") == "." &&
            StringValue(Field(value, "right")) is { } suffix && suffix.StartsWith(':') &&
            Kind(Field(value, "left")) == "class_constant_access_expression" &&
            Children(Field(value, "left")).ToArray() is [var owner, var constant] && Text(constant).Equals("class", StringComparison.OrdinalIgnoreCase) &&
            Resolve(owner, false, true) is {} qualified) return qualified + suffix;
        return null;
    }

    private bool ExtendsFramework(int declaration, string framework)
    {
        int bases = Children(declaration).FirstOrDefault(node => Kind(node) == "base_clause", -1);
        return Resolve(First(bases), false, true) is {} parent && DerivesFrom(parent, framework, 5);
    }
}
