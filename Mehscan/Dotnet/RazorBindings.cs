namespace Mehscan;

internal sealed class RazorBindings
{
    private readonly HashSet<(string Name, string Type)> aliases = [];
    private readonly HashSet<string> imports = new(StringComparer.Ordinal);
    private readonly List<(string Type, string Name)> injections = [];
    private readonly string source;
    private readonly bool encoderImport;
    private readonly bool shadowJson;
    private readonly Dictionary<(string, string), bool> typeMatches = [];

    public RazorBindings(string source)
    {
        this.source = source;
        foreach (var segment in source.AsSpan().Split('\n'))
        {
            var line = source.AsSpan()[segment].Trim();
            if (line.StartsWith("@using ", StringComparison.Ordinal))
            {
                encoderImport |= line.SequenceEqual("@using System.Text.Encodings.Web");
                var binding = line[7..].TrimEnd(';').Trim();
                int equals = binding.IndexOf('=');
                if (equals < 0) imports.Add(binding.ToString());
                else aliases.Add((binding[..equals].Trim().ToString(), binding[(equals + 1)..].Trim().ToString()));
            }
            else if (line.StartsWith("@inject ", StringComparison.Ordinal))
            {
                var fields = line[8..].ToString().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length < 2) continue;
                injections.Add((fields[0], fields[1]));
                shadowJson |= fields[1] == "Json" && fields[0] is not ("IJsonHelper" or "Microsoft.AspNetCore.Mvc.Rendering.IJsonHelper");
            }
        }
        shadowJson |= source.Contains(" Json {") || source.Contains(" Json =>");
    }

    private bool Matches(string actual, string canonical)
    {
        if (actual == canonical) return true;
        if (typeMatches.TryGetValue((actual, canonical), out bool matched)) return matched;
        int dot = canonical.LastIndexOf('.');
        string shortName = canonical[(dot + 1)..];
        matched = !source.Contains("class " + shortName) && !source.Contains("struct " + shortName) &&
            (actual == shortName && imports.Contains(canonical[..dot]) ||
             aliases.Contains((actual, canonical)) ||
             injections.Any(i => i.Name == actual && (i.Type == canonical || encoderImport && i.Type == shortName)));
        return typeMatches[(actual, canonical)] = matched;
    }

    public (string? Encoder, string? Serializer) Identify(string value, bool script)
    {
        if (!value.Contains('(')) return default;
        string compact = string.Concat(value.Where(c => !char.IsWhiteSpace(c)));
        int open = compact.IndexOf('(');
        if (Close(compact, open) != compact.Length - 1) return default;
        string name = compact[..open];
        if (name.EndsWith(".Encode", StringComparison.Ordinal))
        {
            string type = name[..^7];
            if (type.EndsWith(".Default", StringComparison.Ordinal)) type = type[..^8];
            if (Matches(type, "System.Text.Encodings.Web.HtmlEncoder")) return ("html", null);
            if (Matches(type, "System.Text.Encodings.Web.JavaScriptEncoder")) return ("javascript", null);
            if (Matches(type, "System.Text.Encodings.Web.UrlEncoder")) return ("url-component", null);
        }
        if (!script) return default;
        if (name == "Json.Serialize") return (null, shadowJson ? null : "aspnet-ijsonhelper");
        if (!name.EndsWith(".Serialize", StringComparison.Ordinal) ||
            !Matches(name[..^10], "System.Text.Json.JsonSerializer") || compact.Contains("UnsafeRelaxedJsonEscaping"))
            return default;

        var args = compact.AsSpan(open + 1, compact.Length - open - 2);
        int start = 0, count = 0, depth = 0;
        bool options = false, escaped = false;
        char quote = default;
        for (int i = 0; i <= args.Length; i++)
        {
            if (i == args.Length || args[i] == ',' && depth == 0 && quote == default)
            {
                if (i != args.Length || start < i)
                {
                    count++;
                    if (count == 2) options = args[start..i].StartsWith("newJsonSerializerOptions{", StringComparison.Ordinal);
                }
                start = i + 1;
            }
            else if (InQuote(args[i], ref quote, ref escaped)) continue;
            else if (args[i] is '(' or '[' or '{') depth++;
            else if (args[i] is ')' or ']' or '}') depth = Math.Max(0, depth - 1);
        }
        return (null, count == 1 || count == 2 && options ? "system-text-json" : null);
    }

    private static bool InQuote(char c, ref char quote, ref bool escaped)
    {
        if (quote != default)
        {
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == quote) quote = default;
            return true;
        }
        if (c is not ('\'' or '"')) return false;
        quote = c;
        return true;
    }

    public static int Close(string text, int open)
    {
        int depth = 0;
        char quote = default;
        bool escaped = false;
        for (int i = open; i < text.Length; i++)
        {
            char c = text[i];
            if (InQuote(c, ref quote, ref escaped)) continue;
            if (c == '(') depth++;
            else if (c == ')' && --depth == 0) return i;
        }
        return -1;
    }
}
