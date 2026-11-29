namespace Mehscan;

internal sealed partial class NativeDocument
{
    private sealed class FunctionSites
    {
        internal List<Call> Calls { get; } = [];
        internal List<int> Initializers { get; } = [];
        internal List<int> Changes { get; } = [];
    }

    private Dictionary<int, FunctionSites>? scopes;

    private Dictionary<int, FunctionSites> Scopes()
    {
        if (scopes != null) return scopes;
        scopes = [];
        for (int node = 1; node < tree.Count; node++)
        {
            string kind = Kind(node);
            if (kind is not ("call_expression" or "init_declarator" or "assignment_expression" or "update_expression")) continue;
            int scope = Function(node);
            if (scope < 0 || !WellFormed(node)) continue;
            if (!scopes.TryGetValue(scope, out var sites)) scopes.Add(scope, sites = new());
            switch (kind)
            {
                case "call_expression": sites.Calls.Add(Site(node)); break;
                case "init_declarator": sites.Initializers.Add(node); break;
                default: sites.Changes.Add(node); break;
            }
        }
        return scopes;
    }

    private bool SameLocal(int first, int second)
    {
        first = Unwrap(first);
        second = Unwrap(second);
        if (Kind(first) is not ("identifier" or "type_identifier") || Kind(second) is not ("identifier" or "type_identifier") ||
            !tree.Text(first).SequenceEqual(tree.Text(second))) return false;
        string name = Text(first);
        return Names.BindingPosition(first, name) == Names.BindingPosition(second, name);
    }

    private bool Unchanged(FunctionSites sites, int target, int start, int end)
    {
        foreach (int update in sites.Changes)
        {
            if (update <= start) continue;
            if (update >= end) break;
            int destination = Field(update, Kind(update) == "update_expression" ? "argument" : "left");
            if (SameLocal(target, destination) && Applicable(update)) return false;
        }
        return true;
    }

    private bool NoCallCanChange(FunctionSites sites, int target, int start, int end)
    {
        foreach (var call in sites.Calls)
        {
            if (call.Node <= start) continue;
            if (call.Node >= end) break;
            if (!Applicable(call.Node)) continue;
            foreach (int item in call.Args)
            {
                int argument = Unwrap(item);
                if (tree.Language == AstGrep.Language.Cpp && SameLocal(argument, target)) return false;
                if (Kind(argument) == "pointer_expression" && Is(Field(argument, "operator"), "&"u8) &&
                    SameLocal(Field(argument, "argument"), target)) return false;
            }
        }
        return true;
    }

    private int LocalInitializer(FunctionSites sites, int use, bool requireStable = true, bool coversUse = true)
    {
        use = Unwrap(use);
        if (Kind(use) != "identifier") return -1;
        string name = Text(use);
        int position = Names.BindingPosition(use, name);
        foreach (int initializer in sites.Initializers)
        {
            if (initializer >= use || tree[initializer].Start > position) break;
            if (tree[initializer].Start == position && Applicable(initializer) && (!coversUse || Covers(initializer, use)) &&
                (!requireStable || Unchanged(sites, use, initializer, use))) return initializer;
        }
        return -1;
    }

    private (int Site, int Value) AssignedValue(FunctionSites sites, int use)
    {
        use = Unwrap(use);
        if (Kind(use) != "identifier") return (-1, -1);
        int initializer = LocalInitializer(sites, use, requireStable: false);
        for (int i = sites.Changes.Count - 1; i >= 0; i--)
        {
            int update = sites.Changes[i];
            if (update >= use || Inside(use, update)) continue;
            if (update <= initializer) break;
            int operand = Field(update, Kind(update) == "update_expression" ? "argument" : "left");
            if (!SameLocal(operand, use) || !Applicable(update)) continue;
            if (!Is(Field(update, "operator"), "="u8) || !Covers(update, use) || !Dominates(update, use)) return (-1, -1);
            return (update, Field(update, "right"));
        }
        return (initializer, Field(initializer, "value"));
    }

    private int ResolveOptions(FunctionSites sites, int options)
    {
        int initializer = LocalInitializer(sites, options);
        return initializer < 0 ? options : Field(initializer, "value") is >= 0 and var value ? value : options;
    }

    private static bool HasFlag(ReadOnlySpan<byte> expression, ReadOnlySpan<byte> flag)
    {
        for (int start = 0; start < expression.Length;)
        {
            int at = expression[start..].IndexOf(flag);
            if (at < 0) return false;
            at += start;
            int end = at + flag.Length;
            if ((at == 0 || !IdentifierByte(expression[at - 1])) && (end == expression.Length || !IdentifierByte(expression[end])))
                return true;
            start = end;
        }
        return false;
    }

    private static bool IdentifierByte(byte b) => b is (byte)'_' or >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z' or >= (byte)'0' and <= (byte)'9';
    private bool Flag(int node, ReadOnlySpan<byte> flag) => node >= 0 && HasFlag(tree.Text(node), flag);

    private string GlobalApi(Call call) => Names.IsGlobalApi(call.Node, call.Name) ?
        call.Name.StartsWith("::", StringComparison.Ordinal) ? call.Name[2..] : call.Name : "";
}
