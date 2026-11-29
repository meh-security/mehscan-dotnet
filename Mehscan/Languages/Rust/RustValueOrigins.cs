namespace Mehscan;

internal sealed partial class RustDocument
{
    private int ValueOrigin(int expression)
    {
        int n = Unwrap(expression);
        for (int depth = 0; depth < BindingDepth && Kind(n) == "identifier"; depth++)
        {
            if (Lookup(n, Text(n)) is not { Value: >= 0 } binding || !Stable(binding, n)) break;
            n = Unwrap(binding.Value);
        }
        return n;
    }

    private int PeelValueWrappers(int expression)
    {
        int n = ValueOrigin(expression);
        for (int depth = 0; depth < BindingDepth; depth++)
        {
            var call = Site(n);
            if (call.Receiver < 0 || call.Method is not ("unwrap" or "expect" or "ok" or "ok_or" or "ok_or_else" or "as_ref" or "as_mut" or "map_err")) break;
            n = ValueOrigin(call.Receiver);
        }
        return n;
    }

    private bool SameValue(int left, int right, int depth = 0)
    {
        if (depth >= BindingDepth) return false;
        int a = ValueOrigin(left), b = ValueOrigin(right);
        if (a < 0 || b < 0) return false;
        if (a == b) return true;
        if (Kind(a) == "identifier" && Kind(b) == "identifier")
            return Lookup(a, Text(a)) is {} binding && Lookup(b, Text(b)) == binding;
        if (Kind(a) == "self" && Kind(b) == "self") return Function(a) == Function(b);
        if (Kind(a) == "unary_expression" && Kind(b) == "unary_expression" &&
            tree.Text(a).StartsWith("*"u8) && tree.Text(b).StartsWith("*"u8))
            return SameValue(Children(a).FirstOrDefault(-1), Children(b).FirstOrDefault(-1), depth + 1);
        if (Kind(a) == "field_expression" && Kind(b) == "field_expression" && Named(a, "field") == Named(b, "field"))
            return SameValue(Field(a, "value"), Field(b, "value"), depth + 1);
        return Kind(a) == "integer_literal" && Kind(b) == "integer_literal" && Text(a) == Text(b);
    }

    private SourceMatch Match(int n) => source.Match(tree[n].Start, tree[n].End);

    private void CollectFixedFormats()
    {
        if (source.Bytes.AsSpan().IndexOf("format!"u8) < 0) return;
        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) != "macro_invocation" || Macro(n) != "format" || !Admitted(n)) continue;
            var arguments = Children(Children(n).LastOrDefault(-1)).ToArray();
            if (arguments.Length == 0 || String(arguments[0]) is not {} template || !FixedHttpOrigin(template)) continue;
            int value = arguments.Length > 1 ? arguments[1] : -1;
            if (value < 0)
            {
                string? referenced = FormatNames(template).FirstOrDefault();
                if (referenced != null && Lookup(n, referenced) is {} binding) value = binding.Name;
            }
            Synthetic(n, "rust-fixed-origin-url", "validation", "url_destination_validation", Operands(("value", value), ("template", arguments[0])),
                ["CWE-918"], ["rust", "http", "fixed-origin-url", "review:redirect-chain-unresolved"]);
        }
    }

    private static bool FixedHttpOrigin(string template)
    {
        int scheme = template.IndexOf("://", StringComparison.Ordinal);
        if (scheme < 0 || template[..scheme] is not ("http" or "https")) return false;
        int end = template.IndexOfAny(['/', '?', '#', '{', '}', '\\'], scheme + 3);
        if (end < 0 || template[end] is not ('/' or '?' or '#') || !template.AsSpan(end).Contains('{')) return false;
        return Uri.TryCreate(template[..end], UriKind.Absolute, out var uri) && uri.Host.Length > 0 && uri.UserInfo.Length == 0;
    }
}
