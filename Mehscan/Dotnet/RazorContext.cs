namespace Mehscan;

internal enum RazorPosition { Text, HtmlAttribute, Url, ScriptString, ScriptCode, Complex }

internal readonly record struct RazorContext(RazorPosition Position, string? Attribute = null)
{
    public string Tag => Position switch
    {
        RazorPosition.Text => "output-context:html-text",
        RazorPosition.HtmlAttribute => "output-context:html-attribute",
        RazorPosition.Url => "output-context:url-attribute",
        RazorPosition.ScriptString => "output-context:javascript-string",
        RazorPosition.ScriptCode => "output-context:javascript-code",
        _ => "output-context:complex-attribute"
    };
}

// Calls arrive in source order. Remember the script lexer state between expressions.
internal sealed class RazorMarkupContext(string text)
{
    private int cursor, tagStart = -1, tagEnd = -1;
    private bool scriptTag, scriptBody, escaped, lineComment, blockComment;
    private char quote;

    public RazorContext At(int offset)
    {
        while (cursor < offset)
        {
            int i = cursor++;
            char c = text[i];
            if (c == '<')
            {
                tagStart = i;
                var tail = text.AsSpan(i);
                if (tail.StartsWith("<script", StringComparison.OrdinalIgnoreCase))
                {
                    scriptTag = true;
                    scriptBody = false;
                }
                else if (tail.StartsWith("</script", StringComparison.OrdinalIgnoreCase)) scriptTag = scriptBody = false;
            }
            if (c == '>')
            {
                tagEnd = i;
                if (scriptTag)
                {
                    scriptTag = false;
                    scriptBody = true;
                    quote = default;
                    lineComment = blockComment = escaped = false;
                    continue;
                }
            }
            if (!scriptBody) continue;
            char next = cursor < offset ? text[cursor] : default;
            if (lineComment) lineComment = c != '\n';
            else if (blockComment)
            {
                if (c == '*' && next == '/') { cursor++; blockComment = false; }
            }
            else if (quote != default)
            {
                if (escaped) escaped = false;
                else if (c == '\\') escaped = true;
                else if (c == quote) quote = default;
            }
            else if (c == '/' && next == '/') { cursor++; lineComment = true; }
            else if (c == '/' && next == '*') { cursor++; blockComment = true; }
            else if (c is '\'' or '"' or '`') quote = c;
        }
        if (scriptBody) return new(quote != default ? RazorPosition.ScriptString : RazorPosition.ScriptCode);
        if (tagStart <= tagEnd) return new(RazorPosition.Text);
        var tag = text.AsSpan(tagStart + 1, offset - tagStart - 1);
        if (tag.IsEmpty || tag[0] is '!' or '/' or '@') return new(RazorPosition.Text);
        int equals = tag.LastIndexOf('=');
        if (equals < 0) return new(RazorPosition.Text);
        var value = tag[(equals + 1)..].TrimStart();
        if (value.Length > 1 && (value[0] is '\'' or '"' ? value[1..].Contains(value[0]) :
            value.ContainsAny(" \r\n\t\f\v"))) return new(RazorPosition.Text);
        var prefix = tag[..equals].TrimEnd();
        int start = prefix.Length;
        while (start > 0 && (char.IsAsciiLetterOrDigit(prefix[start - 1]) || prefix[start - 1] is '-' or ':' or '_' or '@')) start--;
        string name = prefix[start..].TrimStart('@').ToString().ToLowerInvariant();
        return name switch
        {
            "" => new(RazorPosition.Text),
            "href" or "src" or "action" or "formaction" or "poster" or "cite" or "data" or "background" or "srcset" or "xlink:href" => new(RazorPosition.Url, name),
            "style" or "srcdoc" => new(RazorPosition.Complex, name),
            _ when name.StartsWith("on", StringComparison.Ordinal) => new(RazorPosition.Complex, name),
            _ => new(RazorPosition.HtmlAttribute, name)
        };
    }
}
