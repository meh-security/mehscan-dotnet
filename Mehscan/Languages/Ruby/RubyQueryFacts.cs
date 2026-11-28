namespace Mehscan;

internal sealed partial class RubyOperations
{
    private static bool Quoted(string value) =>
        value.Length >= 2 && value[0] is '"' or '\'' or '`' && value[^1] == value[0];

    // Ruby admits interpolated strings as query operands. The shared v0.19.0
    // query metadata additionally distinguishes percent literals and inline composition.
    private static void AnnotateQuery(Dictionary<string, SourceMatch> captures, List<string> tags)
    {
        var query = captures["query"];
        string text = query.Text;
        bool composed = text.Contains('+') || text.Contains("format(", StringComparison.Ordinal) || text.Contains("Format(", StringComparison.Ordinal);
        if (!composed && Quoted(text)) return;
        tags.Add(composed ? "dynamic-query-composition" : "dynamic-query-operand");
        if (!tags.Contains("review-origin:decision-critical")) tags.Add("review-origin:decision-critical");
        if (!composed)
        {
            tags.Add("query-operand:nonliteral");
            tags.Add("dynamic-origin:unknown");
            captures.Add("dynamic_operand", query);
            return;
        }
        tags.Add("query-composition:inline-expression");
        tags.Add("dynamic-origin:local-expression");
        var names = QueryIdentifiers(text);
        if (names.Count == 0) names.Add(text);
        captures.Add("query_composition", query);
        captures.Add("dynamic_operand", query with { Text = names[0] });
        captures.Add("dynamic_operands", query with { Text = string.Join(", ", names) });
    }

    private static List<string> QueryIdentifiers(string expression)
    {
        var names = new List<string>();
        for (int i = 0; i < expression.Length;)
        {
            char c = expression[i++];
            if (c is '\'' or '"' or '`')
            {
                while (i < expression.Length)
                {
                    char next = expression[i++];
                    if (next == c) break;
                    if (next == '\\' && i < expression.Length) i++;
                }
                continue;
            }
            if (!IdentifierPart(c)) continue;
            int start = i - 1;
            while (i < expression.Length && IdentifierPart(expression[i])) i++;
            if (i - start < 2 || char.IsAsciiDigit(c)) continue;
            string name = expression[start..i];
            if (name is "SELECT" or "INSERT" or "UPDATE" or "DELETE" or "FROM" or "WHERE" or "VALUES" or "format" or
                "sprintf" or "Sprintf" or "String" or "fmt" or "let" or "var" or "const") continue;
            if (!names.Contains(name)) names.Add(name);
        }
        return names;
    }

    private static bool IdentifierPart(char c) => char.IsAsciiLetterOrDigit(c) || c == '_';
}
