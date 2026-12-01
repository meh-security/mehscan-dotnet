namespace Mehscan;

internal sealed partial class PhpDocument
{
    internal const string ModelWriteImplementation = "php_model_write_implementation";
    internal const string ModelWritePath = "mehscan PHP selected model flow 1";
    internal const string WrittenModelSelector = "Eloquent predicate of the selected model";
    internal const string ModelAuthorization = "Permission helper for the selected model";
    internal const string FormAuthorization = "Laravel Form Request authorize()";
    private const string RouteModelRegistration = "Laravel route for the bound model";

    private sealed record ModelOrigin(PhpEvidence Source, PathStep[] Steps);

    private IReadOnlyList<ModelOrigin> ModelWriteOrigins(int receiver, int write)
    {
        int budget = 160;
        return ModelOrigins(receiver, write, 12, ref budget);
    }

    private IReadOnlyList<ModelOrigin> ModelOrigins(int node, int at, int depth, ref int budget)
    {
        node = Unwrap(node);
        if (node < 0 || depth == 0 || --budget < 0) return [];
        if (Kind(node) != "variable_name") return LookupOrigins(node, ref budget);
        if (ValueAt(node, at, checkCalls: true) is >= 0 and var value)
        {
            var origins = ModelOrigins(value, value, depth - 1, ref budget);
            if (origins.Count == 0) return origins;
            int assignment = LastWrite(node, at).Site;
            var permission = ModelPermission(node, assignment, at);
            return [.. origins.Select(origin => origin with
            {
                Steps = [.. origin.Steps, new("assignment", Locate(assignment), null, Text(node)), .. permission]
            })];
        }
        if (LastWrite(node, at).Found) return [];
        if (RouteModelOrigin(node, at) is {} route) return [route];
        List<ModelOrigin> forwarded = [];
        foreach (var (valueRef, use, step) in ForwardedValue(node, at))
        {
            foreach (var origin in valueRef.Document.ModelOrigins(valueRef.Node, use, depth - 1, ref budget))
                forwarded.Add(origin with { Steps = [.. origin.Steps, step] });
            if (budget < 0) break;
        }
        return forwarded;
    }

    private ModelOrigin? RouteModelOrigin(int node, int at)
    {
        int handler = Scope(at);
        if (!inputs.TryGetValue(node, out var source) || !routes.TryGetValue(handler, out var bindings) ||
            Parameter(handler, Text(node), out _) is not (>= 0 and var parameter) ||
            !IsModel(Resolve(Field(parameter, "type"), false, allowOwned: true)) ||
            PassedBetween(Text(node), handler, at)) return null;
        var registrations = bindings.Where(binding => RouteParameter(binding, Text(node)))
            .SelectMany(binding => binding.Facts).Where(fact => fact.Role == "route_registration" && fact.Value == "Laravel route registration")
            .Select(fact => fact.Location).Distinct().Take(4).ToArray();
        if (registrations.Length == 0) return null;
        List<PathStep> steps = [.. registrations.Select(location => new PathStep("alias", location, null, RouteModelRegistration)),
            new("alias", Locate(parameter), null, "Typed Laravel route model parameter")];
        var authorization = Children(Field(handler, "parameters"))
            .Select(formal => FormRequestAuthorization(Resolve(Field(formal, "type"), false, allowOwned: true)))
            .OfType<Reference>().Distinct().Take(2).ToArray();
        if (authorization is [var definition])
            steps.Add(new("alias", definition.Document.Locate(definition.Node), null, FormAuthorization));
        return new(source, [.. steps]);
    }

    private Reference? FormRequestAuthorization(string? type)
    {
        if (type == null || !DerivesFrom(type, LaravelFormRequest, 6) ||
            OwnedMethod(type, "authorize", ancestors: 6) is not {} overrideMethod) return null;
        var (doc, method) = overrideMethod;
        return doc.Field(method, "body") >= 0 && doc.First(doc.Field(method, "parameters")) < 0 &&
            !doc.Children(method).Any(child => doc.Kind(child) == "static_modifier" || doc.Text(child) is "private" or "protected")
            ? overrideMethod : null;
    }

    private PathStep[] ModelPermission(int model, int assignment, int at)
    {
        if (!callsByScope.TryGetValue(Scope(at), out var sites)) return [];
        int index = sites.BinarySearch(at);
        index = index >= 0 ? index - 1 : ~index - 1;
        for (int i = index; i >= 0 && i > index - 64 && sites[i] > assignment; i--)
        {
            int call = sites[i];
            if (Kind(call) != "member_call_expression" || !MandatoryBefore(call, at)) continue;
            string name = FieldText(call, "name");
            if (!name.Equals("authorize", StringComparison.OrdinalIgnoreCase) &&
                !(name.StartsWith("check", StringComparison.OrdinalIgnoreCase) &&
                    name.EndsWith("permission", StringComparison.OrdinalIgnoreCase))) continue;
            if (!PassedTo(call, Text(model)) || OwnedInvocation(call) is not {} target) continue;
            return [new("alias", Locate(call), null, "Permission call for the selected model"),
                new("alias", target.Document.Locate(target.Node), null, ModelAuthorization)];
        }
        return [];
    }

    private IReadOnlyList<ModelOrigin> LookupOrigins(int call, ref int budget)
    {
        Reference? helper = null;
        Reference query = new(this, call);
        int[]? arguments = null;
        if (OwnedInvocation(call) is {} target)
        {
            if (!IsModel(ReturnType(target)) || Arguments(call) is not {} actuals ||
                target.Document.ReturnedModelQuery(target.Node) is not (>= 0 and var producer)) return [];
            helper = target;
            arguments = actuals;
            query = new(target.Document, producer);
        }
        if (!query.Document.ModelLookup(query.Node)) return [];

        List<ModelOrigin> origins = [];
        foreach (var (selectorDoc, selector) in query.Document.QuerySelectors(query.Node, 16))
        {
            if (selectorDoc.Arguments(selector) is not {} args) continue;
            int value = selectorDoc.ModelSelectorOperand(selectorDoc.FieldText(selector, "name").ToLowerInvariant(), args);
            if (value < 0) continue;
            int originNode = helper is {} method ? selectorDoc.LookupArgument(value, value, method.Node, arguments!, 6) : value;
            if (originNode < 0) continue;
            foreach (var (source, steps) in Origins(originNode, originNode, 8, ref budget))
            {
                var predicate = new PathStep("alias", selectorDoc.Locate(selector), null, WrittenModelSelector);
                var result = new PathStep("alias", query.Document.Locate(query.Node), null, "Eloquent lookup returns the selected model");
                PathStep[] trace = helper != null
                    ? [.. steps, predicate, result, new("alias", Locate(call), null, "Selected model returned to the caller")]
                    : [.. steps, predicate, result];
                origins.Add(new(source, trace));
            }
            if (budget < 0) break;
        }
        return origins;
    }

    private int ReturnedModelQuery(int method)
    {
        int body = Field(method, "body");
        if (body < 0 || tree[body].Next - body > 640 || Children(method).Any(node => Kind(node) == "reference_modifier") ||
            Children(body).LastOrDefault(-1) is not (>= 0 and var last) || Kind(last) != "return_statement") return -1;
        for (int node = body + 1; node < tree[body].Next; node++)
            if (Scope(node) == method && node != last && Kind(node) is "return_statement" or "yield_expression") return -1;
        return StableValue(First(last));
    }

    private bool ModelLookup(int node)
    {
        if (!Valid(node) || Kind(node) is not ("member_call_expression" or "scoped_call_expression") ||
            Kind(Field(node, "name")) != "name") return false;
        string method = FieldText(node, "name").ToLowerInvariant();
        if (method is not ("find" or "findorfail" or "first" or "firstorfail" or "sole")) return false;
        if (Kind(node) == "scoped_call_expression")
        {
            string? model = Resolve(Field(node, "scope"), false, allowOwned: true);
            return method is "find" or "findorfail" && IsModel(model) && OwnedInvocation(model, node) == null;
        }
        return BoundType(Field(node, "object"), node) == EloquentBuilder;
    }

    private IEnumerable<Reference> QuerySelectors(int node, int depth)
    {
        if (depth == 0 || !Valid(node) || Kind(node) is not ("member_call_expression" or "scoped_call_expression")) yield break;
        bool isStatic = Kind(node) == "scoped_call_expression";
        int receiver = Field(node, isStatic ? "scope" : "object");
        string method = FieldText(node, "name").ToLowerInvariant();
        if (method is "find" or "findorfail" or "where" or "wherein" or "wherekey")
        {
            string? type = isStatic ? Resolve(receiver, false, allowOwned: true) : BoundType(receiver, node);
            if ((type == EloquentBuilder || IsModel(type)) && OwnedInvocation(type, node) == null) yield return new(this, node);
        }
        if (method is "wherehas" or "orwherehas" && Callback(node) is >= 0 and var closure &&
            Children(Field(closure, "body")).Take(2).ToArray() is [var statement] && Kind(statement) == "expression_statement" &&
            First(statement) is >= 0 and var predicate && Kind(predicate) == "member_call_expression")
            foreach (var selector in QuerySelectors(predicate, depth - 1)) yield return selector;
        if (!isStatic)
            foreach (var selector in QuerySelectors(receiver, depth - 1)) yield return selector;
    }

    private int LookupArgument(int node, int at, int method, int[] arguments, int depth)
    {
        node = Unwrap(node);
        if (depth == 0 || Kind(node) != "variable_name") return -1;
        if (ValueAt(node, at, checkCalls: true) is >= 0 and var value) return LookupArgument(value, value, method, arguments, depth - 1);
        if (LastWrite(node, at).Found) return -1;
        int owner = Scope(at);
        string name = Text(node);
        if (owner == method && Parameter(owner, name, out int position) >= 0 && position < arguments.Length &&
            !PassedBetween(name, owner, at)) return arguments[position];
        return CapturesValue(owner, name) ? LookupArgument(node, executedClosures[owner], method, arguments, depth - 1) : -1;
    }

    private void AddModelWritePaths(PhpEvidence write, IReadOnlyList<ModelOrigin> selection)
    {
        foreach (var (source, steps) in selection)
        {
            string id = EvidenceId.Hash("path-", source.Id + "\0" + write.Id + "\0CWE-639");
            if (!pathIds.Add(id)) continue;
            paths.Add(new(id, source.Id, write.Id, write.Capability, ["CWE-639"], "propagated",
                [new("source", source.Location, source.Id), .. steps, new("sink", write.Location, write.Id)],
                ["Verify route binding, model identity and the authorization applicable to this write."],
                new(ModelWritePath, steps.Length)));
        }
    }
}
