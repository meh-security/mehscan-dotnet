namespace Mehscan;

internal sealed partial class PythonDocument
{
    private readonly Dictionary<int, string> methodParameters = [];
    private readonly Dictionary<int, List<(int Call, int Operand)>> methodInputs = [];

    private void IndexMethodParameter(int method, string name)
    {
        if (!name.StartsWith('_') || name.StartsWith("__", StringComparison.Ordinal) || instanceParameters[method] == null) return;
        int parameter = Children(Field(method, "parameters")).Skip(1).FirstOrDefault(-1);
        // Only the first positional parameter after the instance is inferred.
        int target = Kind(parameter) switch
        {
            "identifier" => parameter,
            "typed_parameter" => Children(parameter).FirstOrDefault(-1),
            "default_parameter" or "typed_default_parameter" => Field(parameter, "name"),
            _ => -1
        };
        if (Kind(target) == "identifier") methodParameters[method] = Text(target);
    }

    private void InvalidateMethodParameter(int scope, string name)
    {
        if (methodParameters.GetValueOrDefault(scope) == name) methodParameters.Remove(scope);
    }

    private void BindMethodCalls()
    {
        if (methodParameters.Count == 0 || source.Bytes.AsSpan().IndexOf("execute"u8) < 0 &&
            source.Bytes.AsSpan().IndexOf("cursor"u8) < 0) return;
        var targets = classMethods.Where(row => row.Value >= 0 && methodParameters.ContainsKey(row.Value) &&
            !fieldValues.ContainsKey(row.Key)).ToLookup(row => row.Key.Name, row => row.Value, StringComparer.Ordinal);
        if (targets.Count == 0) return;

        var rejected = new HashSet<int>();
        for (int node = 1; node < tree.Count; node++)
        {
            if (Kind(node) != "attribute") continue;
            string name = Name(node, "attribute");
            if (!targets.Contains(name)) continue;
            if (InstanceMember(node, scopes[node]) is not {} member)
            {
                rejected.UnionWith(targets[name]);
                continue;
            }
            if (!classMethods.TryGetValue(member, out int method) || !methodParameters.TryGetValue(method, out string? parameter)) continue;
            int call = tree[node].Parent;
            if (Kind(call) != "call" || Field(call, "function") != node || !Valid(call))
            {
                rejected.Add(method);
                continue;
            }
            var args = new PythonArguments(this, Field(call, "arguments"));
            int operand = args.Operand(0, parameter);
            if (operand < 0 || args.OpaqueKeywords || !args.FixedPositionalCount)
            {
                rejected.Add(method);
                continue;
            }
            if (!methodInputs.TryGetValue(method, out var incoming)) methodInputs[method] = incoming = [];
            incoming.Add((call, operand));
        }

        foreach (int method in rejected) methodInputs.Remove(method);
    }

    private List<(int Call, int Operand)>? MethodDeliveries(int node)
    {
        if (Kind(node) != "identifier") return null;
        int scope = scopes[node];
        return methodParameters.GetValueOrDefault(scope) == Text(node) &&
            methodInputs.TryGetValue(scope, out var incoming) && incoming.Count <= 12 ? incoming : null;
    }

    private DatabaseType MethodInputType(int node, IReadOnlySet<string> localModules, int depth)
    {
        if (depth <= 0 || MethodDeliveries(node) is not {} incoming) return DatabaseType.None;
        var type = DatabaseType.None;
        foreach (var (_, operand) in incoming)
        {
            var current = DatabaseReceiver(operand, localModules, depth);
            if (current == DatabaseType.None || type != DatabaseType.None && current != type) return DatabaseType.None;
            type = current;
        }
        return type;
    }

    private int ReceiverOrigin(int node, int depth)
    {
        node = UnwrapSql(node);
        if (depth <= 0) return -1;
        if (Kind(node) == "identifier" && Initializer(node) is >= 0 and var value)
            return ReceiverOrigin(value, depth - 1);
        int function = Field(node, "function");
        return Kind(node) == "call" && Kind(function) == "attribute" && Name(function, "attribute") == "cursor"
            ? ReceiverOrigin(Field(function, "object"), depth - 1) : node;
    }
}
