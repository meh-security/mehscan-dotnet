namespace Mehscan;

internal sealed partial class PythonDocument
{
    private readonly Dictionary<(int Class, string Name), int> classMethods = [];
    private readonly Dictionary<int, List<int>> returnValues = [];
    private readonly Dictionary<(int Class, string Name), List<int>> fieldValues = [];
    private readonly Dictionary<int, string?> instanceParameters = [];

    private void IndexClassMethod(int owner, int method)
    {
        var key = (owner, Name(method, "name"));
        if (!classMethods.TryAdd(key, method)) classMethods[key] = -1;
        // Decorators can replace a method or change the meaning of the first parameter.
        int first = Children(Field(method, "parameters")).FirstOrDefault(-1);
        instanceParameters[method] = Kind(tree[method].Parent) != "decorated_definition" && Kind(first) == "identifier" ? Text(first) : null;
        IndexMethodParameter(method, key.Item2);
    }

    private void IndexClassReturn(int method, int statement)
    {
        if (!returnValues.TryGetValue(method, out var values)) returnValues[method] = values = [];
        values.Add(Children(statement).FirstOrDefault(-1));
    }

    private void IndexFieldAssignment(int member, int value, int method)
    {
        if (InstanceMember(member, method) is not {} key) return;
        if (!fieldValues.TryGetValue(key, out var values)) fieldValues[key] = values = [];
        values.Add(value);
    }

    private (int Class, string Name)? InstanceMember(int member, int method)
    {
        int receiver = Field(member, "object");
        if (Kind(receiver) != "identifier" || !instanceParameters.TryGetValue(method, out string? parameter) ||
            parameter == null || Text(receiver) != parameter) return null;
        return (scopes[method], Name(member, "attribute"));
    }

    private DatabaseType InstanceFieldType(int member, IReadOnlySet<string> localModules, int depth)
    {
        if (depth <= 0 || InstanceMember(member, scopes[member]) is not {} key || classMethods.ContainsKey(key) ||
            !fieldValues.TryGetValue(key, out var values) || values.Count > 12) return DatabaseType.None;
        var type = DatabaseType.None;
        foreach (int value in values)
        {
            if (Kind(value) == "none") continue;
            var current = DatabaseReceiver(value, localModules, depth);
            if (current == DatabaseType.None || type != DatabaseType.None && current != type) return DatabaseType.None;
            type = current;
        }
        return type;
    }

    private DatabaseType InstanceMethodType(int member, IReadOnlySet<string> localModules, int depth)
    {
        if (depth <= 0 || InstanceMember(member, scopes[member]) is not {} key || fieldValues.ContainsKey(key) ||
            !classMethods.TryGetValue(key, out int method) || method < 0 || instanceParameters.GetValueOrDefault(method) == null)
            return DatabaseType.None;
        int annotation = UnwrapType(Field(method, "return_type"));
        if (TypedDatabase(Resolve(annotation, localModules)?.Canonical) is not DatabaseType.None and var declared) return declared;
        if (!returnValues.TryGetValue(method, out var values) || values.Count > 8) return DatabaseType.None;
        var type = DatabaseType.None;
        foreach (int value in values)
        {
            var current = DatabaseReceiver(value, localModules, depth);
            if (current == DatabaseType.None || type != DatabaseType.None && current != type) return DatabaseType.None;
            type = current;
        }
        return type;
    }
}
