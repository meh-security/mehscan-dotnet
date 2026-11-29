namespace Mehscan;

internal sealed partial class NativeBuildProfiles
{
    private static IEnumerable<(string Name, string Body, int Start)> BuildCalls(string source)
    {
        // Remove comments outside quotes while keeping byte positions for block checks.
        char[] text = source.ToCharArray();
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] is '\'' or '"') { i = SkipQuoted(source, i) - 1; continue; }
            if (text[i] != '#') continue;
            while (i < text.Length && text[i] != '\n') text[i++] = ' ';
        }
        string cleaned = new(text);
        for (int i = 0; i < cleaned.Length;)
        {
            int start = i++;
            if (cleaned[start] is '\'' or '"') { i = SkipQuoted(cleaned, start); continue; }
            if (!char.IsAsciiLetter(cleaned[start]) && cleaned[start] != '_') continue;
            while (i < cleaned.Length && (char.IsAsciiLetterOrDigit(cleaned[i]) || cleaned[i] == '_')) i++;
            string name = cleaned[start..i];
            while (i < cleaned.Length && char.IsWhiteSpace(cleaned[i])) i++;
            if (i >= cleaned.Length || cleaned[i] != '(') continue;
            int body = ++i, depth = 1;
            while (i < cleaned.Length && depth > 0)
            {
                switch (cleaned[i])
                {
                    case '\'': case '"': i = SkipQuoted(cleaned, i); continue;
                    case '(': depth++; break;
                    case ')': depth--; break;
                }
                i++;
            }
            if (depth == 0) yield return (name, cleaned[body..(i - 1)], start);
        }
    }

    private static string[] BuildArguments(string body)
    {
        List<string> args = [];
        int start = 0, nesting = 0;
        for (int i = 0; i < body.Length; i++)
        {
            if (body[i] is '\'' or '"') { i = SkipQuoted(body, i) - 1; continue; }
            if (body[i] is '[' or '{' or '(') nesting++;
            else if (body[i] is ']' or '}' or ')') nesting--;
            else if (body[i] == ',' && nesting == 0)
            {
                args.Add(body[start..i].Trim());
                start = i + 1;
            }
        }
        if (nesting != 0) return [];
        args.Add(body[start..].Trim());
        return [.. args];
    }

    private static int SkipQuoted(string text, int start)
    {
        char quote = text[start++];
        while (start < text.Length)
        {
            if (text[start] == '\\') { start = Math.Min(text.Length, start + 2); continue; }
            if (text[start++] == quote) break;
        }
        return start;
    }

    private static IEnumerable<string> LiteralStrings(string value)
    {
        value = value.Trim();
        bool list = value.StartsWith('[') && value.EndsWith(']');
        var parts = list ? BuildArguments(value[1..^1]) : [value];
        List<string> result = [];
        foreach (string part in parts)
        {
            if (part.Length == 0 && list) continue;
            if (part.Length < 2 || part[0] is not ('\'' or '"') || part[^1] != part[0] ||
                SkipQuoted(part, 0) != part.Length || part.AsSpan(1, part.Length - 2).Contains('\\')) return [];
            result.Add(part[1..^1]);
        }
        return result;
    }
}
