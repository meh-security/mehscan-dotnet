using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

// v1.1 identifies trials by their block-YAML bytes. The input is a JSON tree:
// mappings have string keys, sequences use block indentation, and no tags or anchors occur.
internal sealed class EvaluationYaml
{
    private readonly StringBuilder output = new();

    internal static string Encode(JsonArray trials)
    {
        var yaml = new EvaluationYaml();
        yaml.Write(trials, 0);
        return yaml.output.ToString();
    }

    // Callers position the first entry. Subsequent entries align with that entry.
    private void Write(JsonNode? node, int indent)
    {
        switch (node)
        {
            case JsonArray { Count: > 0 } items:
                for (int i = 0; i < items.Count; i++)
                {
                    if (i != 0) output.Append(' ', indent);
                    output.Append("- ");
                    Write(items[i], indent + 2);
                }
                break;
            case JsonObject { Count: > 0 } map:
                bool first = true;
                foreach (var (key, value) in map)
                {
                    if (!first) output.Append(' ', indent);
                    first = false;
                    bool explicitKey = Encoding.UTF8.GetByteCount(key) > 128 || key.Any(Break);
                    if (explicitKey) output.Append("? ");
                    Scalar(key, indent + 2);
                    if (explicitKey) output.Append('\n').Append(' ', indent);
                    output.Append(':');
                    if (value is JsonArray { Count: > 0 } || value is JsonObject { Count: > 0 })
                    {
                        int nested = value is JsonArray ? indent : indent + 2;
                        output.Append('\n').Append(' ', nested);
                        Write(value, nested);
                    }
                    else
                    {
                        output.Append(' ');
                        Write(value, indent + 2);
                    }
                }
                break;
            case JsonValue v when v.GetValueKind() == JsonValueKind.String:
                string text = (string)v!;
                bool endsAtNewLine = Scalar(text, indent);
                if (!endsAtNewLine) output.Append('\n');
                break;
            default:
                output.Append(node?.ToJsonString() ?? "null").Append('\n');
                break;
        }
    }

    private static bool Break(char c) => c is '\n' or '\r' or '\u0085' or '\u2028' or '\u2029';
    private static bool Special(char c) => (c < ' ' && c != '\n') || c is >= '\u007f' and < '\u00a0' or '\ufeff' or '\ufffe' or '\uffff';
    private static bool Blank(char c) => c is ' ' or '\t' || Break(c);

    private bool Scalar(string s, int indent)
    {
        bool multiline = s.Contains('\n');
        bool quote = s.Length == 0 || Ambiguous(s) || s.StartsWith("---", StringComparison.Ordinal) || s.StartsWith("...", StringComparison.Ordinal);
        bool doubleQuote = false;
        if (s.Length != 0)
        {
            quote |= Blank(s[0]) || Blank(s[^1]) || "#,[]{}&*!|>'\"%@`".Contains(s[0]) ||
                (s[0] is '?' or ':' or '-') && (s.Length == 1 || Blank(s[1]));
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (Special(c) || c == ' ' && i + 1 < s.Length && Break(s[i + 1])) doubleQuote = true;
                if (!multiline && Break(c) && i + 1 < s.Length && s[i + 1] == ' ') doubleQuote = true;
                if (Break(c) || c == ':' && (i + 1 == s.Length || Blank(s[i + 1])) || c == '#' && i > 0 && Blank(s[i - 1])) quote = true;
            }
            if (multiline && s[^1] == ' ') doubleQuote = true;
        }
        if (doubleQuote)
        {
            output.Append('"');
            foreach (char c in s)
            {
                string? escape = c switch { '\0' => "0", '\a' => "a", '\b' => "b", '\t' => "t", '\n' => "n", '\v' => "v", '\f' => "f", '\r' => "r",
                    '\u001b' => "e", '\u0085' => "N", '\u2028' => "L", '\u2029' => "P", '"' => "\"", '\\' => "\\", _ => null };
                if (escape != null) output.Append('\\').Append(escape);
                else if (Special(c)) output.Append(c <= 255 ? "\\x" : "\\u").Append(((int)c).ToString(c <= 255 ? "X2" : "X4", CultureInfo.InvariantCulture));
                else output.Append(c);
            }
            output.Append('"');
            return false;
        }
        if (multiline)
        {
            output.Append('|');
            if (s[0] == ' ' || Break(s[0])) output.Append('2');
            if (!Break(s[^1])) output.Append('-');
            else if (s.Length == 1 || Break(s[^2])) output.Append('+');
            output.Append('\n');
            IndentedText(s, indent, false);
            return Break(s[^1]);
        }
        if (quote)
        {
            output.Append('\'');
            IndentedText(s, indent, true);
            output.Append('\'');
        }
        else output.Append(s);
        return false;
    }

    private void IndentedText(string s, int indent, bool quoted)
    {
        bool lineStart = !quoted;
        foreach (char c in s)
        {
            if (lineStart && !Break(c)) output.Append(' ', indent);
            if (quoted && c == '\'') output.Append('\'');
            output.Append(c);
            lineStart = Break(c);
        }
        if (lineStart && quoted) output.Append(' ', indent);
    }

    private static bool Ambiguous(string s)
    {
        if (s is "" or "null" or "Null" or "NULL" or "~" or "true" or "True" or "TRUE" or "false" or "False" or "FALSE"
            or ".nan" or ".NaN" or ".NAN") return true;
        var digits = s.AsSpan(s.StartsWith('+') || s.StartsWith('-') ? 1 : 0);
        if (digits is ".inf" or ".Inf" or ".INF" || digits.Length > 1 && digits[0] == '0' && !digits.ContainsAnyExceptInRange('0', '9'))
            return true;
        if (double.TryParse(s, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint | NumberStyles.AllowExponent,
            CultureInfo.InvariantCulture, out double n) && double.IsFinite(n)) return true;
        if (digits.Length > 2 && digits[0] == '0' && digits[1] is 'x' or 'o' or 'b')
        {
            int radix = digits[1] switch { 'x' => 16, 'o' => 8, _ => 2 };
            UInt128 limit = s.StartsWith('-') ? (UInt128)Int128.MaxValue + 1 : UInt128.MaxValue;
            UInt128 value = 0;
            foreach (char c in digits[2..])
            {
                int d = char.IsAsciiDigit(c) ? c - '0' : char.ToLowerInvariant(c) - 'a' + 10;
                if (!char.IsAsciiHexDigit(c) || d >= radix || value > (limit - (uint)d) / (uint)radix) return false;
                value = value * (uint)radix + (uint)d;
            }
            return true;
        }
        return false;
    }
}
