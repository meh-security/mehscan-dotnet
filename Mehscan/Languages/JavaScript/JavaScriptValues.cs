using System.Text;

namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private static readonly LiteralFact Unknown = new("unknown");
    private static readonly Reachability Reachable = new("reachable");
    private readonly Dictionary<string, List<int>> writes = new(StringComparer.Ordinal);

    private static LiteralFact Known(LiteralValue value) => new("known", value);
    private static string[]? Unique(IEnumerable<string> values) =>
        values.Distinct(StringComparer.Ordinal).ToArray() is { Length: > 0 } distinct ? distinct : null;

    // Use the runtime operand for binding and keep the original node for evidence.
    private int RuntimeOperand(int n)
    {
        while (true)
        {
            switch (Kind(n))
            {
                case "as_expression" or "satisfies_expression" or "non_null_expression" or "parenthesized_expression":
                    n = Children(n).FirstOrDefault(-1);
                    break;
                case "type_assertion":
                    n = Children(n).LastOrDefault(-1);
                    break;
                default:
                    return n;
            }
        }
    }

    private Binding? ValueBinding(int n)
    {
        string name = Text(n);
        var binding = Lookup(name, n);
        if (binding is not { Value: >= 0 } b || b.Value >= n || Contains(b.Value, n)) return null;
        if (writes.TryGetValue(name, out var sites) && sites.Any(w => w > b.Declaration && w < n && Lookup(name, w) == b)) return null;
        return b;
    }

    // A single conditional assignment gives possible provenance. It may not run on every branch.
    private int InitialOrSoleAssignment(int use)
    {
        if (ValueBinding(use) is {} initialized) return RuntimeOperand(initialized.Value);
        string name = Text(use);
        if (Lookup(name, use) is not { Value: < 0 } binding || Kind(binding.Declaration) != "variable_declarator" ||
            !writes.TryGetValue(name, out var sites)) return -1;
        int assigned = -1;
        foreach (int write in sites)
        {
            if (write <= binding.Declaration || Lookup(name, write) != binding) continue;
            if (assigned >= 0 || Kind(write) != "assignment_expression" || Scope(write) != Scope(use) || write >= use)
                return -1;
            assigned = write;
        }
        return RuntimeOperand(Field(assigned, "right"));
    }

    private LiteralFact Literal(int n, int depth = 0)
    {
        if (n < 0 || depth >= 16) return Unknown;
        switch (Kind(n))
        {
            case "true": return Known(new BooleanLiteral(true));
            case "false": return Known(new BooleanLiteral(false));
            case "null": return Known(new NullLiteral());
            case "number": return Known(new NumberLiteral(Text(n).Replace("_", "")));
            case "string":
                var raw = Text(n);
                return raw.Length >= 2 ? Known(new StringLiteral(raw[1..^1].Replace("\\n", "\n").Replace("\\r", "\r")
                    .Replace("\\t", "\t").Replace("\\\"", "\"").Replace("\\'", "'").Replace("\\\\", "\\"))) : Unknown;
            case "property_identifier" or "identifier" or "shorthand_property_identifier":
                string name = Text(n);
                if (ambiguousLiterals.Contains(name)) return new("unknown", References: [name]);
                if (Kind(n) == "property_identifier" && Lookup(name, n) is { Value: >= 0 } assigned && Contains(assigned.Value, n) &&
                    assigned.Value == tree[n].Parent && Member(assigned.Value) is { Length: > 0 } self)
                    return new("unknown", References: [name, self]);
                if (ValueBinding(n) is {} binding)
                {
                    var value = Literal(binding.Value, depth + 1);
                    if (value.Value is not (ArrayLiteral or MapLiteral))
                        return value with { References = Unique(new[] { name }.Concat(value.References ?? [])) };
                }
                return new("unknown", References: [name]);
            case "member_expression":
                var member = Member(n);
                return member.Length > 0 ? new("unknown", References: [member]) : Unknown;
            case "parenthesized_expression": return Literal(Children(n).FirstOrDefault(-1), depth + 1);
            case "unary_expression" when Text(Field(n, "operator")) is "+" or "-":
                var number = Literal(Field(n, "argument"), depth + 1);
                return number.Value is NumberLiteral numeric ? Known(new NumberLiteral(Text(Field(n, "operator")) + numeric.Value)) : Unknown;
            case "binary_expression" when Text(Field(n, "operator")) == "+":
                var left = Literal(Field(n, "left"), depth + 1);
                var right = Literal(Field(n, "right"), depth + 1);
                var refs = Unique((left.References ?? []).Concat(right.References ?? []));
                if (left.Value is StringLiteral a && right.Value is StringLiteral b)
                    return new("known", new StringLiteral(a.Value + b.Value), References: refs);
                var pieces = Fragments(left).Concat(Fragments(right)).ToArray();
                return pieces.Length == 0 ? new("unknown", References: refs) : new("partial", ConstantFragments: pieces, References: refs);
            case "template_string":
                var text = new StringBuilder();
                List<string> fragments = [], references = [];
                bool complete = true;
                foreach (int child in Children(n))
                {
                    if (Kind(child) != "template_substitution") { fragments.Add(Text(child)); text.Append(Text(child)); continue; }
                    int expr = Children(child).FirstOrDefault(-1);
                    references.Add(Text(expr));
                    if (Kind(expr) == "identifier" && Scalar(Literal(expr, depth + 1).Value) is {} scalar) text.Append(scalar);
                    else complete = false;
                }
                return complete ? new("known", new StringLiteral(text.ToString()), References: Unique(references))
                    : new("partial", ConstantFragments: fragments.Count == 0 ? null : [.. fragments], References: Unique(references));
            case "array" or "object":
                bool map = Kind(n) == "object";
                List<LiteralValue> elements = [];
                Dictionary<string, LiteralValue> properties = [];
                List<string> dependencies = [];
                foreach (int child in Children(n))
                {
                    if (map && Kind(child) != "pair") return new("unknown", References: Unique(dependencies));
                    var element = Literal(map ? Field(child, "value") : child, depth + 1);
                    dependencies.AddRange(element.References ?? []);
                    if (element.Value == null) return new("unknown", References: Unique(dependencies));
                    if (!map) elements.Add(element.Value);
                    else
                    {
                        int key = Field(child, "key");
                        string? property = Kind(key) == "property_identifier" ? Text(key) : Scalar(Literal(key, depth + 1).Value);
                        if (property == null) return new("unknown", References: Unique(dependencies));
                        properties[property] = element.Value;
                    }
                }
                return new("known", map ? new MapLiteral(properties) : new ArrayLiteral([.. elements]), References: Unique(dependencies));
            default: return Unknown;
        }
    }

    private static string? Scalar(LiteralValue? value) => value switch
    {
        StringLiteral s => s.Value, NumberLiteral n => n.Value, BooleanLiteral b => b.Value ? "true" : "false", _ => null
    };
    private static IEnumerable<string> Fragments(LiteralFact value) => value.Value is StringLiteral s ? [s.Value] : value.ConstantFragments ?? [];

    private Reachability Reach(int node)
    {
        for (int n = node; tree[n].Parent is int parent && parent >= 0 && !Function(Kind(n)); n = parent)
        {
            if (Kind(parent) == "if_statement" && Literal(Field(parent, "condition")).Value is BooleanLiteral test)
            {
                if (!test.Value && n == Field(parent, "consequence")) return new("unreachable", "condition_always_false");
                if (test.Value && n == Field(parent, "alternative")) return new("unreachable", "condition_always_true");
            }
            if (Kind(parent) is "statement_block" or "program")
                foreach (int prev in Children(parent))
                {
                    if (prev >= n) break;
                    if (ExitReason(prev, 0) is {} reason) return new("unreachable", reason);
                }
        }
        return Reachable;
    }

    private string? ExitReason(int n, int depth)
    {
        if (n < 0 || depth >= 32) return null;
        switch (Kind(n))
        {
            case "return_statement": return "after_return";
            case "throw_statement": return "after_throw";
            case "break_statement": return "after_break";
            case "continue_statement": return "after_continue";
            case "else_clause" or "statement_block": return ExitReason(Children(n).LastOrDefault(-1), depth + 1);
            case "if_statement":
                int yes = Field(n, "consequence"), no = Field(n, "alternative");
                if (Literal(Field(n, "condition")).Value is BooleanLiteral test) return ExitReason(test.Value ? yes : no, depth + 1);
                return no >= 0 && ExitReason(yes, depth + 1) != null && ExitReason(no, depth + 1) != null ? "after_terminating_conditional" : null;
            default: return null;
        }
    }
}
