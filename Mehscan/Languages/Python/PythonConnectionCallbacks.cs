namespace Mehscan;

internal sealed partial class PythonDocument
{
    // Only SQLAlchemy callback files need the extra lexical index.
    private readonly Dictionary<(int Scope, string Name), int>? connectionCallables =
        source.Bytes.AsSpan().IndexOf("sqlalchemy"u8) >= 0 && source.Bytes.AsSpan().IndexOf("listen"u8) >= 0 ? [] : null;
    private readonly Dictionary<(int Scope, string Name), List<(int Site, int Value)>> connectionAssignments = [];
    private readonly Dictionary<int, int> firstConnectionParameters = [];
    private readonly Dictionary<int, int[]> callbackOrigins = [];

    private readonly record struct Delivery(int Call, int Argument, bool Registration);

    private void RecordFirstConnectionParameter(int list, int scope, int target)
    {
        if (connectionCallables != null && Kind(scope) == "function_definition" && !firstConnectionParameters.ContainsKey(scope))
        {
            int first = Children(list).FirstOrDefault(-1);
            int node = first < 0 || Kind(first) is "list_splat_pattern" or "dictionary_splat_pattern" ? -1 :
                Kind(first) is "typed_parameter" ? Children(first).FirstOrDefault(-1) :
                Kind(first) is "default_parameter" or "typed_default_parameter" ? Field(first, "name") : first;
            firstConnectionParameters.Add(scope, node == target && Kind(target) == "identifier" ? target : -1);
        }
    }

    private void InvalidateConnectionParameter((int Scope, string Name) key)
    {
        if (firstConnectionParameters.TryGetValue(key.Scope, out int parameter) && parameter >= 0 && Text(parameter) == key.Name)
            firstConnectionParameters[key.Scope] = -1;
    }

    private void TrackConnectionAssignment((int Scope, string Name) key, int site, int value)
    {
        if (connectionCallables == null) return;
        if (!connectionAssignments.TryGetValue(key, out var assignments)) connectionAssignments[key] = assignments = [];
        assignments.Add((site, value));
    }

    private int ConnectionCallable(int identifier)
    {
        if (connectionCallables == null || Kind(identifier) != "identifier") return -1;
        string name = Text(identifier);
        foreach (int scope in LookupScopes(identifier))
        {
            if (wildcardImports.Contains(scope)) return -1;
            if (!names.ContainsKey((scope, name))) continue;
            return connectionCallables.TryGetValue((scope, name), out int declaration) && declaration < identifier ? declaration : -1;
        }
        return -1;
    }

    private void BindConnectionCallbacks(IReadOnlySet<string> localModules)
    {
        if (connectionCallables is not { Count: > 0 }) return;
        var deliveries = new Dictionary<int, List<Delivery>>();
        var acceptedUses = new HashSet<int>();
        bool registered = false;
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            if (Kind(function) == "attribute" && Name(function, "attribute") is not ("listen" or "listens_for")) continue;
            string? canonical = Resolve(function, localModules)?.Canonical;
            if (canonical is not ("sqlalchemy.event.listen" or "sqlalchemy.event.listens_for" or
                "sqlalchemy.event.api.listen" or "sqlalchemy.event.api.listens_for") || !Valid(call)) continue;
            var args = new PythonArguments(this, Field(call, "arguments"));
            if (String(args.Operand(1, "identifier")) != "connect" || args.OpaqueKeywords || !args.FixedPositionalCount ||
                args.HasKeyword("named") && Kind(args.Keyword("named")) != "false" ||
                !EngineTarget(args.Operand(0, "target"), localModules, 5)) continue;
            int callback;
            if (canonical.EndsWith(".listens_for", StringComparison.Ordinal))
            {
                int decorator = tree[call].Parent;
                if (!SingleCallbackDecorator(decorator, out callback) || !SynchronousFunction(callback)) continue;
            }
            else
            {
                int reference = args.Operand(2, "fn");
                callback = ConnectionCallable(reference);
                if (callback < 0 || Kind(tree[callback].Parent) == "decorated_definition" || !SynchronousFunction(callback)) continue;
                acceptedUses.Add(reference);
            }
            Add(callback, new(call, -1, Registration: true));
            registered = true;
        }
        if (!registered) return;

        foreach (int call in calls)
        {
            int reference = Field(call, "function");
            int handler = ConnectionCallable(reference);
            if (handler < 0 || !SynchronousFunction(handler) || !Valid(call) ||
                !firstConnectionParameters.TryGetValue(handler, out int parameter) || parameter < 0) continue;
            int parent = tree[handler].Parent;
            if (Kind(parent) == "decorated_definition" && (!deliveries.TryGetValue(handler, out var configured) || !configured.Any(s => s.Registration))) continue;
            var args = new PythonArguments(this, Field(call, "arguments"));
            int value = args.Operand(0, Text(parameter));
            Add(handler, new(call, args.OpaqueKeywords || !args.FixedPositionalCount ? -1 : value, Registration: false));
            acceptedUses.Add(reference);
        }

        // An escaped function value or an alternate caller with unknown operands
        // could supply a different receiver. Leave those helpers unresolved.
        var escaped = new HashSet<int>();
        var targetNames = deliveries.Keys.Select(key => Name(key, "name")).ToHashSet(StringComparer.Ordinal);
        for (int node = 1; node < tree.Count; node++)
        {
            if (Kind(node) != "identifier" || acceptedUses.Contains(node) || !targetNames.Contains(Text(node))) continue;
            if (DeclarationOrMember(node)) continue;
            if (ConnectionCallable(node) is >= 0 and var callable && deliveries.ContainsKey(callable) && node != Field(callable, "name"))
                escaped.Add(callable);
        }

        foreach (int handler in deliveries.Keys)
            if (Sources(handler, 8) is {} origins) callbackOrigins[handler] = origins;

        int[]? Sources(int handler, int depth)
        {
            if (depth == 0 || escaped.Contains(handler) || !deliveries.TryGetValue(handler, out var incoming) ||
                incoming.Count > 16 || firstConnectionParameters.GetValueOrDefault(handler, -1) < 0) return null;
            List<int> sites = [];
            foreach (var edge in incoming)
            {
                if (edge.Registration)
                    sites.Add(edge.Call);
                else
                {
                    int supplier = ParameterSupplier(edge.Argument, 5);
                    if (supplier < 0 || Sources(supplier, depth - 1) is not {} upstream) return null;
                    sites.AddRange(upstream);
                    sites.Add(edge.Call);
                }
                if (sites.Count > 48) return null;
            }
            return sites.Distinct().Order().ToArray();
        }

        void Add(int callback, Delivery edge)
        {
            if (!deliveries.TryGetValue(callback, out var incoming)) deliveries[callback] = incoming = [];
            incoming.Add(edge);
        }
    }

    private bool SynchronousFunction(int node) => !tree.Children(node).Any(child => Kind(child) == "async");

    private bool SingleCallbackDecorator(int node, out int handler)
    {
        handler = -1;
        if (Kind(node) != "decorator") return false;
        int wrapper = tree[node].Parent;
        if (Children(wrapper).Take(3).ToArray() is not [var decorator, var definition] || decorator != node ||
            Kind(definition) != "function_definition") return false;
        handler = definition;
        return true;
    }

    private bool DeclarationOrMember(int node)
    {
        int parent = tree[node].Parent;
        return Kind(parent) is "function_definition" or "class_definition" or "keyword_argument" && Field(parent, "name") == node ||
            Kind(parent) == "attribute" && Field(parent, "attribute") == node;
    }

    private int ParameterSupplier(int node, int depth)
    {
        node = UnwrapSql(node);
        if (depth <= 0 || Kind(node) != "identifier") return -1;
        int scope = scopes[node];
        if (firstConnectionParameters.TryGetValue(scope, out int parameter) && parameter >= 0 && Text(parameter) == Text(node))
            return scope;
        return ParameterSupplier(Initializer(node), depth - 1);
    }

    private bool CallbackParameter(int node) => ParameterSupplier(node, 1) is >= 0 and var handler && callbackOrigins.ContainsKey(handler);

    private bool EngineTarget(int node, IReadOnlySet<string> localModules, int depth)
    {
        node = UnwrapSql(node);
        if (depth <= 0 || node < 0 || MemberWritten(node)) return false;
        if (Kind(node) == "attribute" && Name(node, "attribute") == "sync_engine")
            return EngineTarget(Field(node, "object"), localModules, depth - 1);
        if (Kind(node) == "identifier")
        {
            if (parameterTypes.TryGetValue((scopes[node], Text(node)), out int annotation))
                return TypedDatabase(Resolve(annotation, localModules)?.Canonical) == DatabaseType.AlchemyEngine;
            if (Initializer(node) is >= 0 and var value)
                return EngineTarget(value, localModules, depth - 1);
            string name = Text(node);
            foreach (int scope in LookupScopes(node))
            {
                if (wildcardImports.Contains(scope)) return false;
                if (!names.ContainsKey((scope, name))) continue;
                if (!connectionAssignments.TryGetValue((scope, name), out var writes) || writes.Count > 12) return false;
                // Engine selection often happens in separate configuration branches.
                // Every known assignment must yield the same engine contract.
                return writes.Any(write => write.Site >= 0 && write.Site < node) &&
                    writes.All(write => write.Site >= 0 && EngineTarget(write.Value, localModules, depth - 1));
            }
            return false;
        }
        if (Kind(node) != "call") return false;
        int function = Field(node, "function");
        if (Resolve(function, localModules)?.Canonical is "sqlalchemy.create_engine" or "sqlalchemy.engine.create_engine" or
            "sqlalchemy.ext.asyncio.create_async_engine" or "sqlalchemy.ext.asyncio.engine.create_async_engine") return true;
        int wrapper = ConnectionCallable(function);
        if (wrapper < 0 || Kind(tree[wrapper].Parent) == "decorated_definition" || !SynchronousFunction(wrapper)) return false;
        var statements = Children(Field(wrapper, "body")).Take(3).ToArray();
        int returned = statements switch
        {
            [var only] => only,
            [var doc, var final] when Kind(doc) == "expression_statement" && Kind(Children(doc).FirstOrDefault(-1)) == "string" => final,
            _ => -1
        };
        return Kind(returned) == "return_statement" && EngineTarget(Children(returned).FirstOrDefault(-1), localModules, depth - 1);
    }
}
