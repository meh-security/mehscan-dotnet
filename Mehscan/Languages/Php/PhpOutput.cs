namespace Mehscan;

internal sealed partial class PhpDocument
{
    internal const string NumericOutputProof = "php_native_numeric_output";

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
            int tag = shortEcho ? outputTags[output] : output;
            if (MarkupContext(tag) is {} context)
            {
                facts.Add(new("content", "output_context", Locate(operand), context, ["rendering_context", "encoding_contract"]));
                if (context != "html_text" && tags == null) tags = [ContextSensitiveOutput];
            }
            if (shortEcho && bladeOutputs?.Contains(tree[tag].Start) == true)
            {
                facts.AddRange(BladeCallers());
                tags = [.. tags ?? [], "blade", "raw-output"];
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
        if (pendingShortEcho < 0 || !tree[node].Named || tree[node].Extra || Parent(node) != Parent(pendingShortEcho)) return;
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
        private string? rawElement;
        private string? openingRawElement;

        internal string? Current => inComment ? "html_comment" : inTag ? (quote == 0 ? "html_tag" : "html_quoted_attribute") :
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
                        if (ch == quote) quote = 0;
                    }
                    else if (ch is (byte)'"' or (byte)'\'') quote = ch;
                    else if (ch == '>')
                    {
                        inTag = false;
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
