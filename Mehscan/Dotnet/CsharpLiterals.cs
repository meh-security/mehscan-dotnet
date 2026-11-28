using System.Text;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private sealed record Constant(int Initializer, int Scope, int Declaration);
    private Dictionary<string, List<Constant>>? constants;
    private readonly HashSet<string> ambiguous = new(StringComparer.Ordinal);
    private readonly HashSet<string> enumMembers = new(StringComparer.Ordinal);
    private static readonly LiteralFact UnknownValue = new("unknown");

    private static bool DynamicOperand(string expression, LiteralFact literal)
    {
        string text = expression.TrimStart('@');
        return literal.Value is not StringLiteral && !(text.StartsWith('"') && text.EndsWith('"'));
    }

    // The shared origin pass also records the language of interpolated operands
    // when the current fragments fold to a known string.
    private static bool ReviewLanguageOperand(string expression, LiteralFact literal)
    {
        bool interpolated = expression.Contains('{') && (expression.StartsWith("$\"", StringComparison.Ordinal) ||
            expression.StartsWith("$@\"", StringComparison.Ordinal) || expression.StartsWith("@$\"", StringComparison.Ordinal));
        bool quoted = expression.Length >= 2 && expression[0] is '"' or '\'' or '`' && expression[^1] == expression[0];
        return interpolated || literal.Value is not StringLiteral && !quoted;
    }

    private static bool Identifier(string value)
    {
        bool first = true;
        foreach (var rune in value.AsSpan().EnumerateRunes())
        {
            if (rune.Value != '_' && !(first ? Rune.IsLetter(rune) : Rune.IsLetterOrDigit(rune))) return false;
            first = false;
        }
        return !first;
    }

    private void IndexConstants()
    {
        constants = new(StringComparer.Ordinal);
        var constantContexts = new Dictionary<int, bool>();
        for (int n = 0; n < tree.Count; n++)
        {
            if (Kind(n) == "enum_member_declaration")
            {
                int owner = FindAncestor(n, "enum_declaration");
                if (owner >= 0) enumMembers.Add($"{Name(owner)}.{Name(n)}");
            }
            if (Kind(n) == "identifier" && tree.Ancestors(n).Take(2).Any(a => Kind(a).Contains("parameter")))
                ambiguous.Add(Text(n));
            if (Kind(n) != "variable_declarator") continue;
            string name = Name(n);
            if (!Identifier(name)) continue;
            if (!tree.Ancestors(n).Take(4).Any(HasConst))
            {
                ambiguous.Add(name);
                continue;
            }
            int initializer = tree.Field(n, "value");
            if (initializer < 0) initializer = Named(n).LastOrDefault(c => c != tree.Field(n, "name"), -1);
            if (initializer < 0) continue;
            int scope = tree.Ancestors(n).FirstOrDefault(a => Kind(a) is "block" or "declaration_list");
            if (!constants.TryGetValue(name, out var bindings)) constants.Add(name, bindings = []);
            bindings.Add(new(initializer, scope, n));
        }

        bool HasConst(int n)
        {
            if (constantContexts.TryGetValue(n, out bool found)) return found;
            var bytes = tree.Text(n);
            found = bytes.IndexOf(" const "u8) >= 0 || bytes.StartsWith("const "u8);
            return constantContexts[n] = found;
        }
    }

    private LiteralFact Literal(int node, int depth = 0, HashSet<string>? visiting = null)
    {
        if (node < 0 || depth >= 16) return UnknownValue;
        if (constants == null) IndexConstants();
        string text = Text(node).Trim(), kind = Kind(node);
        if (text is "true" or "True" or "false" or "False") return new("known", new BooleanLiteral(text is "true" or "True"));
        if (text is "null" or "nil" or "None") return new("known", new NullLiteral());
        if (kind.Contains("interpolated")) return Interpolation(text, node, depth, visiting);
        if (kind.Contains("string") && text.Length >= 2 && text[0] is '"' or '\'' && text[0] == text[^1])
            return new("known", new StringLiteral(text[1..^1].Replace("\\n", "\n").Replace("\\r", "\r")
                .Replace("\\t", "\t").Replace("\\\"", "\"").Replace("\\'", "'").Replace("\\\\", "\\")));
        if ((kind.Contains("integer") || kind.Contains("real_literal") || kind.Contains("number") || kind.Contains("float") || kind.Contains("decimal"))
            && text.Length > 0 && char.IsAsciiDigit(text[0])) return new("known", new NumberLiteral(text.Replace("_", "")));
        if (kind.Contains("parenthesized") || kind is "argument" or "expression_list" or "equals_value_clause")
        {
            var children = Named(node).Take(2).ToArray();
            if (children.Length == 1) return Literal(children[0], depth + 1, visiting);
        }
        if (kind == "binary_expression")
        {
            int left = tree.Field(node, "left"), right = tree.Field(node, "right");
            if (left < 0 || right < 0 || !source.Preview(tree[left].End, tree[right].Start, false).AsSpan().Trim().SequenceEqual("+")) return UnknownValue;
            var a = Literal(left, depth + 1, visiting);
            var b = Literal(right, depth + 1, visiting);
            var refs = (a.References ?? []).Concat(b.References ?? []).Distinct(StringComparer.Ordinal).ToArray();
            if (a.Value is StringLiteral x && b.Value is StringLiteral y)
                return new("known", new StringLiteral(x.Value + y.Value), References: Nonempty(refs));
            if (a.Value is StringLiteral || b.Value is StringLiteral || a.State == "partial" || b.State == "partial")
            {
                var fragments = Fragments(a).Concat(Fragments(b)).ToArray();
                if (fragments.Length > 0) return new("partial", ConstantFragments: fragments, References: Nonempty(refs));
            }
            return new("unknown", References: Nonempty(refs));
        }
        string normalized = text.Replace("::", ".");
        if (enumMembers.Contains(normalized)) return new("known", new EnumLiteral(normalized));
        if (Identifier(text)) return Reference(text, node, depth, visiting);
        return normalized.Contains('.') && normalized.Split('.').All(Identifier) ? new("unknown", References: [normalized]) : UnknownValue;
    }

    private LiteralFact Reference(string name, int node, int depth, HashSet<string>? visiting)
    {
        var unknown = new LiteralFact("unknown", References: [name]);
        if (ambiguous.Contains(name) || !constants!.TryGetValue(name, out var bindings)) return unknown;
        Constant? closest = null;
        foreach (var b in bindings)
            if (b.Declaration < node && b.Scope <= node && node < tree[b.Scope].Next && (closest == null || b.Scope >= closest.Scope))
                closest = b;
        if (closest == null) return unknown;
        visiting ??= new(StringComparer.Ordinal);
        if (!visiting.Add(name)) return unknown;
        var result = Literal(closest.Initializer, depth + 1, visiting);
        visiting.Remove(name);
        return result.References?.Contains(name) == true ? result : result with { References = [name, .. result.References ?? []] };
    }

    private static string[]? Nonempty(string[] items) => items.Length == 0 ? null : items;
    private static string? Scalar(LiteralValue? v) => v switch
    {
        BooleanLiteral b => b.Value ? "true" : "false", NullLiteral => "null", StringLiteral s => s.Value,
        EnumLiteral e => e.Value, NumberLiteral n => n.Value, _ => null
    };
    private static IEnumerable<string> Fragments(LiteralFact fact) => Scalar(fact.Value) is {} value ? [value] : fact.ConstantFragments ?? [];

    private LiteralFact Interpolation(string text, int node, int depth, HashSet<string>? visiting)
    {
        int quote = text.IndexOfAny(['"', '\'']);
        if (quote < 0 || quote + 1 >= text.Length) return UnknownValue;
        var body = text.AsSpan(quote + 1, text.Length - quote - 2);
        var rendered = new StringBuilder();
        List<string> fragments = [], refs = [];
        bool known = true;
        int cursor = 0, search = 0;
        while (search < body.Length)
        {
            int relative = body[search..].IndexOf('{');
            if (relative < 0) break;
            int open = search + relative;
            if (open + 1 < body.Length && body[open + 1] == '{') { search = open + 2; continue; }
            AddText(body[cursor..open]);
            int close = body[(open + 1)..].IndexOf('}');
            if (close < 0) return Partial();
            close += open + 1;
            string name = body[(open + 1)..close].Trim().ToString();
            if (name.Length > 0) refs.Add(name);
            string normalized = name.Replace("::", ".");
            string? value = Identifier(name) ? Scalar(Reference(name, node, depth + 1, visiting).Value) :
                enumMembers.Contains(normalized) ? normalized : null;
            if (value != null) rendered.Append(value);
            else known = false;
            cursor = search = close + 1;
        }
        AddText(body[cursor..]);
        return known ? new("known", new StringLiteral(Unescape(rendered.ToString())), References: Nonempty([.. refs])) : Partial();

        static string Unescape(string s) => s.Replace("{{", "{").Replace("}}", "}");
        void AddText(ReadOnlySpan<char> part)
        {
            if (part.IsEmpty) return;
            rendered.Append(part);
            fragments.Add(Unescape(part.ToString()));
        }
        LiteralFact Partial() => new("partial", ConstantFragments: Nonempty([.. fragments]), References: Nonempty([.. refs]));
    }
}
