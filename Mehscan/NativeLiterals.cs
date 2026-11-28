using AstGrep;
using System.Globalization;
using System.Text;
using System.Text.Json.Serialization;

namespace Mehscan;

[JsonPolymorphic(TypeDiscriminatorPropertyName = "kind")]
[JsonDerivedType(typeof(BooleanLiteral), "boolean")]
[JsonDerivedType(typeof(NumberLiteral), "number")]
[JsonDerivedType(typeof(StringLiteral), "string")]
[JsonDerivedType(typeof(ArrayLiteral), "array")]
[JsonDerivedType(typeof(MapLiteral), "map")]
[JsonDerivedType(typeof(NullLiteral), "null")]
[JsonDerivedType(typeof(EnumLiteral), "enum")]
internal abstract record LiteralValue;
internal sealed record BooleanLiteral(bool Value) : LiteralValue;
internal sealed record NumberLiteral(string Value) : LiteralValue;
internal sealed record EnumLiteral(string Value) : LiteralValue;
internal sealed record StringLiteral(string Value) : LiteralValue;
internal sealed record ArrayLiteral(LiteralValue[] Value) : LiteralValue;
internal sealed record MapLiteral(Dictionary<string, LiteralValue> Value) : LiteralValue;
internal sealed record NullLiteral : LiteralValue;
internal sealed record LiteralFact(string State, LiteralValue? Value = null, string[]? ConstantFragments = null, string[]? References = null);

internal sealed class NativeLiterals(SyntaxTree tree, NativeCallIndex names)
{
    private static readonly LiteralFact Unknown = new("unknown");
    private static readonly LiteralFact True = new("known", new BooleanLiteral(true));
    private static readonly LiteralFact False = new("known", new BooleanLiteral(false));
    private static readonly LiteralFact Null = new("known", new NullLiteral());

    private string Text(int node) => Encoding.UTF8.GetString(tree.Text(node));
    private int OnlyChild(int node)
    {
        int found = -1;
        for (int i = node + 1; i < tree[node].Next; i = tree[i].Next)
        {
            if (!tree[i].Named || tree[i].Extra) continue;
            if (found >= 0) return -1;
            found = i;
        }
        return found;
    }

    public LiteralFact Evaluate(int node, int depth = 0)
    {
        if (node < 0 || depth >= 16) return Unknown;
        switch (tree.KindName(node))
        {
            case "true": case "false":
                string boolean = Text(node);
                return names.Macro(boolean, node) ? Reference(boolean) : boolean == "true" ? True : False;
            case "null":
                string nullName = Text(node);
                return nullName == "nullptr" && !names.Macro(nullName, node) ? Null : Reference(nullName);
            case "number_literal":
                return new("known", new NumberLiteral(Text(node)));
            case "string_literal":
                return DecodeString(Text(node)) is {} decoded ? new("known", new StringLiteral(decoded)) : Unknown;
            case "raw_string_literal":
                if (!tree.Text(node).StartsWith("R\""u8) && !tree.Text(node).StartsWith("u8R\""u8)) return Unknown;
                for (int i = node + 1; i < tree[node].Next; i = tree[i].Next)
                    if (tree.KindName(i) == "raw_string_content") return new("known", new StringLiteral(Text(i)));
                return new("known", new StringLiteral(""));
            case "concatenated_string":
                return AdjacentStrings(node, depth);
            case "parenthesized_expression":
                return Evaluate(OnlyChild(node), depth + 1);
            case "condition_clause":
                return Evaluate(names.Field(node, "value"), depth + 1);
            case "identifier": case "field_identifier":
                return Reference(Text(node));
            case "qualified_identifier": case "field_expression":
                string path = Text(node).Replace("::", ".", StringComparison.Ordinal);
                return path.Split('.').All(NativeCallIndex.Identifier) ? Reference(path) : Unknown;
            case "unary_expression":
                int op = names.Field(node, "operator");
                if (op < 0) return Unknown;
                var inner = Evaluate(names.Field(node, "argument"), depth + 1);
                if (tree.Text(op).SequenceEqual("!"u8) && Truth(inner) is {} truth) return truth ? False : True;
                if ((tree.Text(op).SequenceEqual("-"u8) || tree.Text(op).SequenceEqual("+"u8)) && inner.Value is NumberLiteral number &&
                    !number.Value.StartsWith('-') && !number.Value.StartsWith('+'))
                    return new("known", new NumberLiteral(Text(op) + number.Value));
                return Unknown;
            case "binary_expression":
                // '+' may be pointer arithmetic or an overloaded C++ operator.
                int operation = names.Field(node, "operator");
                if (operation < 0 || !tree.Text(operation).SequenceEqual("+"u8)) return Unknown;
                var left = Evaluate(names.Field(node, "left"), depth + 1);
                var right = Evaluate(names.Field(node, "right"), depth + 1);
                var refs = (left.References ?? []).Concat(right.References ?? []).Distinct(StringComparer.Ordinal).ToArray();
                return refs.Length == 0 ? Unknown : new("unknown", References: refs);
            default: return Unknown;
        }
    }

    private static LiteralFact Reference(string name) => new("unknown", References: [name]);

    private LiteralFact AdjacentStrings(int node, int depth)
    {
        List<string> fragments = [], refs = [];
        bool complete = true;
        for (int i = node + 1; i < tree[node].Next; i = tree[i].Next)
        {
            if (!tree[i].Named || tree[i].Extra) continue;
            var part = Evaluate(i, depth + 1);
            if (part.Value is StringLiteral s) fragments.Add(s.Value);
            else complete = false;
            if (part.References != null) refs.AddRange(part.References);
        }
        if (complete) return new("known", new StringLiteral(string.Concat(fragments)));
        return new(fragments.Count == 0 ? "unknown" : "partial", ConstantFragments: fragments.Count == 0 ? null : fragments.ToArray(),
            References: refs.Count == 0 ? null : refs.Distinct(StringComparer.Ordinal).ToArray());
    }

    // Decode simple narrow string escapes in one pass. Target-dependent byte values stay unknown.
    private static string? DecodeString(string text)
    {
        var span = text.AsSpan();
        if (span.StartsWith("u8", StringComparison.Ordinal)) span = span[2..];
        if (span.Length < 2 || span[0] != '"' || span[^1] != '"') return null;
        span = span[1..^1];
        if (!span.Contains('\\')) return span.ToString();
        var result = new StringBuilder(span.Length);
        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if (c != '\\') { result.Append(c); continue; }
            if (++i == span.Length) return null;
            c = span[i];
            if (c == '\n') continue;
            if (c == '\r' && i + 1 < span.Length && span[i + 1] == '\n') { i++; continue; }
            if (c is >= '0' and <= '7' || c == 'x')
            {
                bool hex = c == 'x';
                int start = hex ? i + 1 : i, end = start, value = 0;
                while (end < span.Length && (hex ? char.IsAsciiHexDigit(span[end]) : end - start < 3 && span[end] is >= '0' and <= '7'))
                {
                    value = value * (hex ? 16 : 8) + HexDigit(span[end++]);
                    if (value > 127) return null;
                }
                if (end == start) return null;
                i = end - 1; result.Append((char)value); continue;
            }
            if (c is 'u' or 'U')
            {
                int length = c == 'u' ? 4 : 8;
                if (span.Length - i - 1 < length || !uint.TryParse(span.Slice(i + 1, length), NumberStyles.AllowHexSpecifier,
                    CultureInfo.InvariantCulture, out uint value) || !Rune.TryCreate(value, out var scalar)) return null;
                result.Append(scalar.ToString()); i += length; continue;
            }
            char? decoded = c switch
            {
                '\\' or '"' or '\'' or '?' => c, 'n' => '\n', 't' => '\t', 'r' => '\r', 'a' => '\a',
                'b' => '\b', 'f' => '\f', 'v' => '\v', _ => null
            };
            if (decoded == null) return null;
            result.Append(decoded.Value);
        }
        return result.ToString();
    }

    private static int HexDigit(char c) => char.IsAsciiDigit(c) ? c - '0' : char.ToLowerInvariant(c) - 'a' + 10;

    internal static bool? Truth(LiteralFact fact)
    {
        if (fact.Value is BooleanLiteral b) return b.Value;
        if (fact.Value is NullLiteral) return false;
        if (fact.Value is not NumberLiteral number) return null;
        // Zero/nonzero suffices here. Avoid conversion or overflow for large integer tokens.
        var digits = number.Value.AsSpan();
        if (!digits.IsEmpty && digits[0] is '+' or '-') digits = digits[1..];
        int radix = 10;
        if (digits.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) { radix = 16; digits = digits[2..]; }
        else if (digits.StartsWith("0b", StringComparison.OrdinalIgnoreCase)) { radix = 2; digits = digits[2..]; }
        else if (digits.Length > 1 && digits[0] == '0') radix = 8;
        int i = 0, count = 0;
        bool nonzero = false;
        for (; i < digits.Length; i++)
        {
            if (digits[i] == '\'') continue;
            if (!char.IsAsciiHexDigit(digits[i]) || HexDigit(digits[i]) >= radix) break;
            nonzero |= digits[i] != '0'; count++;
        }
        return count > 0 && digits[i..].IndexOfAnyExcept("uUlL") < 0 ? nonzero : null;
    }
}
