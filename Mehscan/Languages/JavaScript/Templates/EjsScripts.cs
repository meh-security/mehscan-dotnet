using System.Text;

namespace Mehscan;

internal static class EjsScripts
{
    internal const string Extension = ".ejs";
    internal static bool Supports(string path) => Path.GetExtension(path).Equals(Extension, StringComparison.OrdinalIgnoreCase);

    internal static byte[]? Extract(byte[] source)
    {
        // One character per byte makes markup searches preserve UTF-8 offsets.
        string markup = Encoding.Latin1.GetString(source);
        var result = new byte[source.Length];
        for (int i = 0; i < source.Length; i++) result[i] = source[i] is 10 or 13 ? source[i] : (byte)' ';
        bool copied = false;
        int position = 0;
        while (markup.IndexOf("<script", position, StringComparison.OrdinalIgnoreCase) is int start && start >= 0)
        {
            int open = markup.IndexOf('>', start);
            if (open < 0) break;
            int close = markup.IndexOf("</script>", open + 1, StringComparison.OrdinalIgnoreCase);
            if (close < 0) break;
            var tag = markup.AsSpan(start, open - start + 1);
            bool executable = !tag.Contains("type=", StringComparison.OrdinalIgnoreCase) || tag.Contains("javascript", StringComparison.OrdinalIgnoreCase) ||
                tag.Contains("type=\"module\"", StringComparison.OrdinalIgnoreCase) || tag.Contains("type='module'", StringComparison.OrdinalIgnoreCase);
            var body = source.AsSpan(open + 1, close - open - 1);
            if (executable && !Encoding.UTF8.GetString(body).AsSpan().IsWhiteSpace())
            {
                body.CopyTo(result.AsSpan(open + 1));
                copied = true;
            }
            position = close + 9;
        }
        if (!copied) return null;
        for (int cursor = 0; cursor < result.Length;)
        {
            int start = result.AsSpan(cursor).IndexOf("<%"u8);
            if (start < 0) break;
            start += cursor;
            int end = result.AsSpan(start + 2).IndexOf("%>"u8);
            if (end < 0) break;
            var directive = result.AsSpan(start, end + 4);
            bool token = directive.Length == "MEHSCAN_TOKEN"u8.Length && string.Concat(Encoding.ASCII.GetString(directive)
                .Where(c => char.IsAsciiLetterOrDigit(c) || c == '_')).Contains("apitoken", StringComparison.OrdinalIgnoreCase);
            for (int i = 0; i < directive.Length; i++) if (directive[i] is not (10 or 13)) directive[i] = (byte)' ';
            (token ? "MEHSCAN_TOKEN"u8 : "null"u8).CopyTo(directive);
            cursor = start + directive.Length;
        }
        return result;
    }
}
