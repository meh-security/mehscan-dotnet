namespace Mehscan;

internal sealed partial class PythonDocument
{
    private HashSet<int>? changedContainers;

    private int StableContainer(int expression)
    {
        int value = StableValue(expression);
        if (Kind(value) is not ("dictionary" or "list" or "set")) return value;
        return ContainerChanged(value) ? -1 : value;
    }

    private bool ContainerChanged(int value) => (changedContainers ??= ContainerWrites()).Contains(value);

    private HashSet<int> ContainerWrites()
    {
        HashSet<int> changed = [];
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            if (Kind(function) != "attribute" || Name(function, "attribute") is not ("update" or "setdefault" or "pop" or "popitem" or "clear" or
                "append" or "extend" or "insert" or "remove" or "discard" or "add" or "sort" or "reverse" or "__setitem__" or "__delitem__" or
                "difference_update" or "intersection_update" or "symmetric_difference_update")) continue;
            Mark(Field(function, "object"));
        }
        for (int node = 1; node < tree.Count; node++)
        {
            if (Kind(node) != "subscript" || !IsWriteTarget(node)) continue;
            Mark(Field(node, "value"));
        }
        return changed;

        void Mark(int receiver)
        {
            int origin = StableValue(receiver);
            if (origin >= 0) changed.Add(origin);
        }
    }

    private string[]? LiteralStrings(int node)
    {
        node = StableContainer(node);
        if (Kind(node) is not ("list" or "tuple" or "set")) return null;
        var values = Children(node).Take(129).Select(String).ToArray();
        return values.Length <= 128 && values.All(value => value != null) ? [.. values.Select(value => value!)] : null;
    }

    private Dictionary<string, int>? DictionaryItems(int node)
    {
        node = StableContainer(node);
        if (Kind(node) != "dictionary") return null;
        Dictionary<string, int> result = new(StringComparer.Ordinal);
        foreach (int pair in Children(node))
        {
            if (result.Count >= 64 || Kind(pair) != "pair" || String(Field(pair, "key")) is not {} key || Field(pair, "value") is not (>= 0 and var value))
                return null;
            result[key] = value;
        }
        return result;
    }
}
