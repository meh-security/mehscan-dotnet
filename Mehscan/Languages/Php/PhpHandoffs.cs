namespace Mehscan;

internal sealed partial class PhpDocument
{
    private sealed record Invocation(Reference Site, int[] Arguments);
    private readonly Dictionary<int, List<Invocation>> callers = [];
    private readonly Dictionary<int, List<RouteBinding>> inheritedRoutes = [];
    private readonly Dictionary<int, int> executedClosures = [];
    private const string LaravelRequest = "illuminate\\http\\request";
    private const string LaravelFormRequest = "illuminate\\foundation\\http\\formrequest";

    internal static void IndexHandoffs(PhpDocument[] documents)
    {
        var queue = new Queue<(Reference Target, RouteBinding Binding, int Depth)>();
        foreach (var doc in documents)
        foreach (var (handler, bindings) in doc.routes)
        foreach (var binding in bindings)
            queue.Enqueue((new(doc, handler), binding, 0));

        while (queue.TryDequeue(out var item))
        {
            var (target, binding, depth) = item;
            var (doc, owner) = target;
            if (!doc.inheritedRoutes.TryGetValue(owner, out var bindings)) doc.inheritedRoutes[owner] = bindings = [];
            if (bindings.Count >= 24 || bindings.Contains(binding)) continue;
            bindings.Add(binding);
            if (depth == 6 || !doc.callsByScope.TryGetValue(owner, out var sites)) continue;
            foreach (int call in sites)
            {
                if (doc.Callback(call) is >= 0 and var closure)
                {
                    doc.executedClosures.TryAdd(closure, call);
                    queue.Enqueue((new(doc, closure), binding, depth + 1));
                }
                if (doc.OwnedInvocation(call) is not {} service || doc.Arguments(call) is not { Length: > 0 } args) continue;
                if (!service.Document.callers.TryGetValue(service.Node, out var invoking)) service.Document.callers[service.Node] = invoking = [];
                var site = new Reference(doc, call);
                if (invoking.Count >= 24) continue;
                if (!invoking.Any(edge => edge.Site == site)) invoking.Add(new(site, args));
                queue.Enqueue((service, binding, depth + 1));
            }
        }
    }

    private IReadOnlyList<RouteBinding>? EffectiveRoutes(int owner) =>
        inheritedRoutes.GetValueOrDefault(owner) ?? routes.GetValueOrDefault(owner);

    internal bool HasRouteContext => inheritedRoutes.Count != 0;

    private bool RequestType(string? type) => type is LaravelRequest or SymfonyRequest
        ? !project.IsClass(type) : type != null && DerivesFrom(type, LaravelFormRequest, 6);

    private Reference? OwnedInvocation(int call, int depth = 5)
    {
        if (depth <= 0 || Kind(Field(call, "name")) != "name") return null;
        string? type = Kind(call) switch
        {
            "member_call_expression" or "nullsafe_member_call_expression" => BoundType(Field(call, "object"), call, depth),
            "scoped_call_expression" when FieldText(call, "scope") == "self" && classes[call] != 0 => ClassName(classes[call]),
            "scoped_call_expression" => Resolve(Field(call, "scope"), false, allowOwned: true),
            _ => null
        };
        return OwnedInvocation(type, call);
    }

    private Reference? OwnedInvocation(string? type, int call)
    {
        if (type == null || !project.IsClass(type) || Kind(Field(call, "name")) != "name") return null;
        var target = OwnedMethod(type, FieldText(call, "name"), ancestors: 5);
        if (target is not {} method || method.Document.Kind(method.Document.Parent(method.Node)) != "declaration_list" ||
            method.Document.Field(method.Node, "body") < 0) return null;
        bool isStatic = method.Document.Children(method.Node).Any(child => method.Document.Kind(child) == "static_modifier");
        return isStatic == (Kind(call) == "scoped_call_expression") ? target : null;
    }

    private bool PassedByValue(int call, string variable)
    {
        if (Kind(call) != "member_call_expression" || classes[call] == 0 || Arguments(call) is not {} args) return false;
        int receiver = Field(call, "object");
        string? type = FieldText(call, "object") == "$this" ? ClassName(classes[call]) :
            Kind(receiver) == "member_access_expression" && FieldText(receiver, "object") == "$this" &&
            propertyTypes.TryGetValue((classes[call], FieldText(receiver, "name")), out int annotation)
            ? Resolve(annotation, false, allowOwned: true) : null;
        if (OwnedInvocation(type, call) is not {} target) return false;
        var doc = target.Document;
        var formals = doc.Children(doc.Field(target.Node, "parameters")).ToArray();
        for (int i = 0; i < args.Length; i++)
            if (Kind(args[i]) == "variable_name" && Text(args[i]) == variable &&
                (i >= formals.Length || doc.Kind(formals[i]) != "simple_parameter" ||
                    doc.Children(formals[i]).Any(child => doc.Kind(child) == "reference_modifier"))) return false;
        return true;
    }

    private int Callback(int call)
    {
        if (Kind(Field(call, "name")) != "name") return -1;
        string name = FieldText(call, "name").ToLowerInvariant();
        if (name is not ("transaction" or "wherehas" or "orwherehas")) return -1;
        if (name == "transaction" && Kind(call) == "scoped_call_expression" && Resolve(Field(call, "scope"), false) == LaravelDb &&
            Arguments(call) is { Length: 1 or 2 } transaction && Kind(transaction[0]) is "anonymous_function" or "arrow_function")
            return transaction[0];
        if (name is "wherehas" or "orwherehas" && Kind(call) == "member_call_expression" &&
            BoundType(Field(call, "object"), call) == EloquentBuilder &&
            Arguments(call) is { Length: 2 or 3 } relation && StringValue(relation[0]) != null && Kind(relation[1]) is "anonymous_function" or "arrow_function")
            return relation[1];
        return -1;
    }

    private int Parameter(int owner, string variable, out int position)
    {
        position = 0;
        foreach (int param in Children(Field(owner, "parameters")))
        {
            if (Kind(param) is not ("simple_parameter" or "property_promotion_parameter") ||
                Children(param).Any(child => Kind(child) == "reference_modifier")) break;
            if (FieldText(param, "name") == variable) return param;
            position++;
        }
        return -1;
    }

    private bool CapturesValue(int scope, string variable)
    {
        if (!executedClosures.ContainsKey(scope) || variable == "$this") return false;
        if (Kind(scope) == "arrow_function") return Parameter(scope, variable, out _) < 0;
        int clause = Children(scope).FirstOrDefault(child => Kind(child) == "anonymous_function_use_clause", -1);
        return Children(clause).Any(child => Kind(child) == "variable_name" && Text(child) == variable);
    }

    private IEnumerable<(Reference Value, int At, PathStep Step)> ForwardedValue(int node, int at)
    {
        if (Kind(node) != "variable_name" || LastWrite(node, at).Found) yield break;
        int owner = Scope(at);
        string variable = Text(node);
        if (owner == 0)
            foreach (var render in bladeRenders)
                if (render.Values.TryGetValue(variable, out int value))
                    yield return (new(render.Site.Document, value), value,
                        new("alias", render.Site.Document.Locate(render.Site.Node), null, "template variable " + variable));
        if (callers.TryGetValue(owner, out var entries) && Parameter(owner, variable, out int position) >= 0 &&
            !PassedBetween(variable, owner, at))
        {
            foreach (var (site, args) in entries)
                if (position < args.Length)
                    yield return (new(site.Document, args[position]), args[position], new("alias", site.Document.Locate(site.Node), null, "parameter " + variable));
        }
        if (CapturesValue(owner, variable))
            yield return (new(this, node), executedClosures[owner], new("alias", Locate(owner), null, variable));
    }

    private bool RouteRequest(int expression, int at, int depth)
    {
        if (depth == 0 || Kind(expression) != "variable_name") return false;
        int owner = Scope(at);
        string variable = Text(expression);
        if (ValueAt(expression, at, checkCalls: true) is >= 0 and var alias)
            return RouteRequest(Unwrap(alias), alias, depth - 1);
        if (LastWrite(expression, at).Found) return false;
        if (routes.TryGetValue(owner, out var bindings) && bindings.Count > 0 &&
            Parameter(owner, variable, out _) is >= 0 and var parameter &&
            RequestType(Resolve(Field(parameter, "type"), false, allowOwned: true))) return true;
        if (callers.TryGetValue(owner, out var entries) && Parameter(owner, variable, out int position) >= 0 &&
            entries.Any(edge => position < edge.Arguments.Length &&
                edge.Site.Document.RouteRequest(edge.Arguments[position], edge.Arguments[position], depth - 1))) return true;
        return CapturesValue(owner, variable) && RouteRequest(expression, executedClosures[owner], depth - 1);
    }
}
