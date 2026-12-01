namespace Mehscan;

internal sealed partial class PhpDocument
{
    internal const string NumericOutputProof = "php_native_numeric_output";
    internal const string FixedOutputProof = "php_fixed_output_text_alternatives";
    internal const string BladeOutput = "blade";

    private void CollectOutput(int output, bool shortEcho = false)
    {
        int[] operands = (shortEcho ? Children(output).Take(1) : Children(output)).SelectMany(
            child => Kind(child) == "sequence_expression" ? Children(child) : [child]).ToArray();
        foreach (int operand in operands)
        {
            List<OperandFact> facts = [];
            string[]? tags = null;
            int value = Unwrap(operand);
            if (EncodedOutput(operand))
            {
                int encoder = StableValue(operand);
                facts.Add(new("content", "encoding_call", Locate(encoder), Text(Field(encoder, "function")),
                    ["options_and_hooks", "exact_output_context", "complete_operand"]));
                tags = [EncodingContextResearch];
            }
            if (operands.Length == 1 && IsNumericOutput(value))
                facts.Add(new("content", "numeric_output", Locate(operand), Capture(operand).Text, [NumericOutputProof]));
            else if (FixedTextAlternatives(value, 8))
                facts.Add(new("content", "operand_boundary", Locate(operand), Capture(operand).Text, [FixedOutputProof]));
            else if (OutputOrigin(operand) is {} producer)
                facts.Add(producer);
            int tag = shortEcho ? outputTags[output] : output;
            if (MarkupContext(tag) is {} context)
            {
                facts.Add(new("content", "output_context", Locate(operand), context, ["rendering_context", "encoding_contract"]));
                if (context is "html_script" or "html_style" or "html_tag" || context.StartsWith("active_attribute:", StringComparison.Ordinal))
                    tags = [.. tags ?? [], ContextSensitiveOutput];
            }
            if (shortEcho && bladeOutputs?.Contains(tree[tag].Start) == true)
            {
                facts.AddRange(BladeCallers());
                facts.Add(new("template_operation", "query_structure", source.Locate(0, source.Bytes.Length), "local_callable_context", []));
                tags = [.. tags ?? [], BladeOutput, "raw-output"];
            }
            Emit("php-html-output", operand, new() { ["content"] = operand }, tags: tags,
                facts: facts.Count == 0 ? null : [.. facts]);
        }
    }

    internal const string ContextSensitiveOutput = "php-context-sensitive-output";
    private readonly Dictionary<int, int> outputTags = [];
    private int pendingShortEcho = -1;
    private Dictionary<int, string>? markup;

    private void IndexOutput(int node, string kind)
    {
        if (kind == "php_tag")
        {
            pendingShortEcho = tree.Text(node).SequenceEqual("<?="u8) ? node : -1;
            return;
        }
        if (pendingShortEcho < 0 || !tree[node].Named || tree[node].Extra) return;
        int block = Parent(pendingShortEcho);
        if (Kind(block) == "text_interpolation") block = Parent(block);
        if (Parent(node) != block) return;
        if (kind == "expression_statement") outputTags[node] = pendingShortEcho;
        pendingShortEcho = -1;
    }

    private string? MarkupContext(int tag)
    {
        if (markup == null)
        {
            markup = [];
            var html = new PhpMarkupContext();
            for (int node = 1; node < tree.Count; node++)
            {
                if (Kind(node) == "text") html.Read(tree.Text(node));
                if (Kind(node) is "php_tag" or "echo_statement" or "print_intrinsic" && html.Current is {} kind) markup[node] = kind;
            }
        }
        return markup.GetValueOrDefault(tag);
    }

    private bool IsNumericOutput(int value) => Kind(value) switch
    {
        "cast_expression" => FieldText(value, "type").ToLowerInvariant() is "int" or "integer" or "bool" or "boolean",
        "function_call_expression" => ExactBuiltin(value) is "intval" or "strlen" or "count" or "sizeof" &&
            Arguments(value) is { Length: > 0 },
        _ => false
    };

    private sealed class PhpMarkupContext
    {
        private bool seenTag;
        private bool inTag;
        private bool inComment;
        private byte quote;
        private string? activeAttribute;
        private string? rawElement;
        private string? openingRawElement;

        internal string? Current => inComment ? "html_comment" : inTag ? (quote == 0 ? "html_tag" : activeAttribute ?? "html_quoted_attribute") :
            rawElement != null ? rawElement : seenTag ? "html_text" : null;

        internal void Read(ReadOnlySpan<byte> text)
        {
            for (int i = 0; i < text.Length; i++)
            {
                var tail = text[i..];
                if (inComment)
                {
                    if (tail.StartsWith("-->"u8)) { inComment = false; i += 2; }
                    continue;
                }
                byte ch = text[i];
                if (inTag)
                {
                    if (quote != 0)
                    {
                        if (ch == quote)
                        {
                            quote = 0;
                            activeAttribute = null;
                        }
                    }
                    else if (ch is (byte)'"' or (byte)'\'') quote = ch;
                    else if (ch == '=') activeAttribute = AttributeContext(text[..i]);
                    else if (ch == '>')
                    {
                        inTag = false;
                        activeAttribute = null;
                        rawElement = openingRawElement;
                        openingRawElement = null;
                    }
                    continue;
                }
                if (ch != '<') continue;
                if (rawElement != null && !(rawElement == "html_script" ? Tag(tail, "</script"u8) : Tag(tail, "</style"u8))) continue;
                if (tail.StartsWith("<!--"u8)) { inComment = true; i += 3; }
                else if (tail.Length > 1 && (AsciiLetter(tail[1]) || tail[1] == '/'))
                {
                    seenTag = true;
                    inTag = true;
                    openingRawElement = Tag(tail, "<script"u8) ? "html_script" : Tag(tail, "<style"u8) ? "html_style" : null;
                }
            }
        }

        private static string? AttributeContext(ReadOnlySpan<byte> text)
        {
            int end = text.Length;
            while (end > 0 && (text[end - 1] is (byte)' ' or >= (byte)'\t' and <= (byte)'\r')) end--;
            int start = end;
            while (start > 0 && (char.IsAsciiLetterOrDigit((char)text[start - 1]) || text[start - 1] is (byte)'-' or (byte)'_' or (byte)':')) start--;
            if (end - start is < 2 or > 32) return null;
            string name = System.Text.Encoding.ASCII.GetString(text[start..end]).ToLowerInvariant();
            return name is "href" or "src" or "srcdoc" or "style" or "action" or "formaction" or "data" or "xlink:href" or "srcset" or
                "poster" or "background" or "ping" or "manifest" ||
                name.StartsWith("on", StringComparison.Ordinal) ? "active_attribute:" + name : null;
        }

        private static bool Tag(ReadOnlySpan<byte> input, ReadOnlySpan<byte> name)
        {
            if (input.Length <= name.Length || input[name.Length] is not ((byte)'>' or (byte)'/' or (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')) return false;
            for (int i = 0; i < name.Length; i++)
            {
                byte observed = input[i];
                if (observed is >= (byte)'A' and <= (byte)'Z') observed += 32;
                if (observed != name[i]) return false;
            }
            return true;
        }

        private static bool AsciiLetter(byte ch) => ch is >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z';
    }
}
