namespace Mehscan;

internal static class PhpBlade
{
    internal static bool IsTemplate(string path) => path.EndsWith(".blade.php", StringComparison.OrdinalIgnoreCase);

    // Project raw echoes into PHP short echo tags at the same byte offsets.
    // The original source remains authoritative for text, captures and locations.
    internal static (byte[] Bytes, HashSet<int>? Outputs) Project(byte[] source)
    {
        byte[]? projected = null;
        HashSet<int>? outputs = null;
        var text = source.AsSpan();
        for (int i = 0; i < text.Length; i++)
        {
            var tail = text[i..];
            if (tail.StartsWith("{{--"u8))
            {
                int close = tail[4..].IndexOf("--}}"u8);
                if (close < 0) break;
                i += close + 7;
            }
            else if (Directive(tail, "@verbatim"u8) || Directive(tail, "@php"u8))
            {
                bool verbatim = tail[1] == 'v';
                int length = verbatim ? 9 : 4;
                var closing = verbatim ? "@endverbatim"u8 : "@endphp"u8;
                int close = tail[length..].IndexOf(closing);
                if (close < 0) break;
                i += length + close + closing.Length - 1;
            }
            else if (tail.StartsWith("{!!"u8) && (i == 0 || text[i - 1] != '@'))
            {
                int expression = i + 3;
                int length = EndOfRawEcho(text[expression..]);
                if (length < 0) continue;
                int end = expression + length;
                projected ??= (byte[])source.Clone();
                "<?="u8.CopyTo(projected.AsSpan(i));
                "?> "u8.CopyTo(projected.AsSpan(end));
                (outputs ??= []).Add(i);
                i = end + 2;
            }
        }
        return (projected ?? source, outputs);
    }

    private static bool Directive(ReadOnlySpan<byte> tail, ReadOnlySpan<byte> marker) => tail.StartsWith(marker) &&
        (tail.Length == marker.Length || tail[marker.Length] is (byte)' ' or (byte)'\r' or (byte)'\n' or (byte)'\t');

    private static int EndOfRawEcho(ReadOnlySpan<byte> expression)
    {
        byte quote = 0;
        for (int i = 0; i < expression.Length && i < 32768; i++)
        {
            byte value = expression[i];
            if (quote != 0)
            {
                if (value == '\\') i++;
                else if (value == quote) quote = 0;
            }
            else if (value is (byte)'\'' or (byte)'"' or (byte)'`') quote = value;
            else if (expression[i..].StartsWith("!!}"u8)) return i;
            else if (expression[i..].StartsWith("/*"u8))
            {
                int close = expression[(i + 2)..].IndexOf("*/"u8);
                if (close < 0) break;
                i += close + 3;
            }
            else if (expression[i..].StartsWith("?>"u8) || expression[i..].StartsWith("{!!"u8)) break;
        }
        return -1;
    }
}

internal sealed partial class PhpDocument
{
    private sealed record BladeRender(Reference Site, Dictionary<string, int> Values);
    private readonly List<BladeRender> bladeRenders = [];
    private HashSet<int>? bladeOutputs;
    internal void AttachBladeOutput(HashSet<int>? outputs) => bladeOutputs = outputs;

    internal void IndexBladeCalls()
    {
        foreach (int call in calls)
        {
            if (Kind(call) != "function_call_expression" || !FieldText(call, "function").TrimStart('\\').Equals("view", StringComparison.OrdinalIgnoreCase) ||
                Resolve(Field(call, "function"), true) != "view" || Arguments(call) is not { Length: 1 or 2 } args ||
                StringValue(args[0]) is not { Length: > 0 and <= 128 } name ||
                name.Split('.').Any(part => part.Length == 0 || !part.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '_' or '-')) ||
                project.File("resources/views/" + name.Replace('.', '/') + ".blade.php") is not {} template || template.bladeOutputs == null ||
                template.bladeRenders.Count >= 16) continue;
            var values = new Dictionary<string, int>(StringComparer.Ordinal);
            if (args.Length == 2 && Kind(args[1]) == "array_creation_expression")
                foreach (int item in Children(args[1]).Take(32))
                    if (Children(item).ToArray() is [var key, var value] && StringValue(key) is {} keyName)
                        values["$" + keyName] = value;
            template.bladeRenders.Add(new(new(this, call), values));
        }
    }

    private IEnumerable<OperandFact> BladeCallers() => bladeRenders.Select(render => new OperandFact("template_caller", "semantic_definition",
        render.Site.Document.Locate(render.Site.Node), "literal Laravel view call", ["view_data_mapping", "final_response_context"]));
}
