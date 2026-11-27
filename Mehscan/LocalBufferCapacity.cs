using AstGrep;

namespace Mehscan;

// Index declarations and statement boundaries once per translation unit. Node indices
// are in source order, so lookup can skip directly to the copy's following statement.
internal sealed class LocalBufferCapacity
{
    internal const string CapacityRule = "c-family-local-buffer-capacity";
    internal const string TerminationRule = "c-family-local-string-termination";
    private readonly SyntaxTree tree;
    private readonly NativeCallIndex names;
    private readonly ConditionalAvailability conditional;
    private readonly SourceText source;
    private readonly Dictionary<(int Scope, string Name), List<int>> declarations = [];
    private readonly List<int> statements = [];

    public LocalBufferCapacity(SyntaxTree tree, NativeCallIndex names, ConditionalAvailability conditional, SourceText source)
    {
        this.tree = tree;
        this.names = names;
        this.conditional = conditional;
        this.source = source;
        for (int node = 0; node < tree.Count; node++)
        {
            string kind = tree.KindName(node);
            if (kind is "for_range_loop" or "lambda_capture_initializer" or "structured_binding_declarator")
            {
                if (AvailabilityAt(node).State != "excluded")
                    foreach (var (owner, identifier) in names.IntroducedNames(node))
                        Declare(owner, System.Text.Encoding.UTF8.GetString(tree.Text(identifier)), identifier);
                continue;
            }
            bool parameter = kind is "parameter_declaration" or "optional_parameter_declaration";
            bool declaration = parameter || kind is "declaration" or "field_declaration";
            bool statement = kind == "declaration" || kind != "compound_statement" && kind.EndsWith("_statement", StringComparison.Ordinal);
            if ((!declaration && !statement) || AvailabilityAt(node).State == "excluded") continue;
            if (statement) statements.Add(node);
            if (!declaration) continue;
            int scope = names.BindingScope(node, parameter);
            if (scope < 0) continue;
            for (int child = node + 1; child < tree[node].Next; child = tree[child].Next)
            {
                if (tree.FieldName(child) != "declarator" || names.DeclarationName(child) is not {} name) continue;
                Declare(scope, name, child);
            }
        }
    }

    private void Declare(int scope, string name, int node)
    {
        if (!declarations.TryGetValue((scope, name), out var list)) declarations[(scope, name)] = list = [];
        list.Add(node);
    }

    private Availability AvailabilityAt(int node) => conditional.At(tree[node].Start, tree[node].End);
    private SourceMatch Capture(int node) => source.Match(tree[node].Start, tree[node].End, false);

    private int Binding(int node, string name)
    {
        for (int scope = tree[node].Parent; scope >= 0; scope = tree[scope].Parent)
        {
            if (!declarations.TryGetValue((scope, name), out var list)) continue;
            // Members declared after an inline method still hide outer declarations.
            if (tree.KindName(scope) == "field_declaration_list") return list[^1];
            int index = list.BinarySearch(node);
            if (index < 0) index = ~index - 1;
            if (index >= 0) return list[index];
        }
        return -1;
    }

    private int ArraySize(int binding, int call)
    {
        if (binding < 0 || tree.KindName(tree[binding].Parent) != "declaration") return -1;
        int array = tree.KindName(binding) == "init_declarator" ? names.Field(binding, "declarator") : binding;
        if (array < 0 || tree.KindName(array) != "array_declarator") return -1;
        int declaredName = names.Field(array, "declarator");
        if (declaredName < 0 || tree.KindName(declaredName) != "identifier") return -1;
        if (!conditional.Covers(tree[array], tree[call])) return -1;
        int type = names.Field(tree[binding].Parent, "type");
        if (type >= 0 && tree.KindName(type) == "sized_type_specifier") type = names.Field(type, "type");
        if (type < 0) return -1;
        if (tree.Text(type).SequenceEqual("char"u8))
        {
            if (names.Macro("char", type)) return -1;
        }
        else if (!tree.Text(type).SequenceEqual("uint8_t"u8) || names.Macro("uint8_t", type)) return -1;
        return names.Field(array, "size");
    }

    public void Append(int node, CallEvidence call, string api, List<CallEvidence> output)
    {
        var destination = call.Captures["destination"];
        bool stringCopy = api is "strncpy" or "strncat";
        int binding = Binding(node, destination.Text);
        int sizeNode = names.Macro(destination.Text, node) ? -1 : ArraySize(binding, node);
        if (sizeNode < 0 || !call.Captures.TryGetValue("size", out var size))
        {
            output.Add(stringCopy ? call with { Tags = [..call.Tags, "string-termination:unproven"] } : call);
            return;
        }

        var capacity = Capture(sizeNode);
        call.Captures.Add("capacity", capacity);
        nuint? bytes = Integer(tree.Text(sizeNode));
        int argList = names.Field(node, "arguments");
        int countNode = -1;
        for (int i = argList + 1; i < tree[argList].Next; i = tree[i].Next)
            if (tree[i].Start == size.Location.Start.ByteOffset && tree[i].End == size.Location.End.ByteOffset) { countNode = i; break; }
        nuint? count = countNode < 0 ? null : Integer(tree.Text(countNode));
        int terminator = stringCopy && bytes is > 0
            ? Terminator(node, binding, destination, bytes.Value) : -1;
        bool sufficient = (count <= bytes || IsSizeOf(countNode, destination)) &&
            (!stringCopy || api == "strncpy" && terminator >= 0);

        List<string> tags = [..call.Tags];
        if (stringCopy && terminator < 0) tags.Add("string-termination:unproven");
        if (api == "strncat") tags.Add("buffer-capacity:destination-offset-unproven");
        if (count > bytes) tags.Add("buffer-capacity:known-insufficient");
        else if (sufficient) tags.Add("buffer-capacity:proven-sufficient");
        output.Add(call with { Tags = tags.ToArray() });
        if (!sufficient) return;

        output.Add(call with
        {
            Id = call.Id + "-capacity", RuleId = CapacityRule, Kind = "validation", Capability = "buffer_capacity_validation",
            Confidence = "high", CweCandidates = ["CWE-120", "CWE-787", "CWE-805"],
            Captures = new() { ["destination"] = destination, ["size"] = size, ["capacity"] = capacity },
            Tags = ["native", "memory", "exact-local-capacity"], RelatedEvidence = [call.Id],
            Provenance = new("ast", "tree-sitter local capacity analysis", 1)
        });
        if (terminator < 0) return;
        var assignment = Capture(terminator);
        output.Add(call with
        {
            Id = call.Id + "-termination", RuleId = TerminationRule, Kind = "validation", Capability = "string_termination_validation",
            Confidence = "high", Location = assignment.Location, CweCandidates = ["CWE-170"],
            Captures = new() { ["destination"] = destination, ["capacity"] = capacity, ["terminator"] = assignment },
            Tags = ["native", "string", "exact-local-termination"], RelatedEvidence = [call.Id],
            Provenance = new("ast", "tree-sitter local string termination analysis", 1)
        });
    }

    private int StraightLineBlock(int node)
    {
        for (int parent = tree[node].Parent; parent >= 0; parent = tree[parent].Parent)
        {
            switch (tree.KindName(parent))
            {
                case "compound_statement": return parent;
                case "expression_statement": case "preproc_if": case "preproc_ifdef": case "preproc_elif": case "preproc_else": continue;
                default: return -1;
            }
        }
        return -1;
    }

    private int Terminator(int call, int binding, SourceMatch destination, nuint capacity)
    {
        int block = StraightLineBlock(call);
        if (block < 0) return -1;
        int first = statements.BinarySearch(tree[call].Next);
        for (int i = first < 0 ? ~first : first; i < statements.Count && statements[i] < tree[block].Next; i++)
        {
            int statement = statements[i];
            if (tree.KindName(statement) != "expression_statement") break;
            int assignment = NamedChild(statement);
            if (assignment < 0 || tree.KindName(assignment) != "assignment_expression" || !Operator(assignment, "="u8)) break;
            int left = names.Field(assignment, "left"), right = names.Field(assignment, "right");
            if (right < 0 || !(tree.Text(right).SequenceEqual("0"u8) || tree.Text(right).SequenceEqual("'\\0'"u8))) break;
            if (left < 0 || tree.KindName(left) != "subscript_expression") break;
            int array = names.Field(left, "argument");
            if (!SameName(array, destination) || names.Macro(destination.Text, assignment) || Binding(assignment, destination.Text) != binding) break;
            int index = names.Field(left, "index");
            if (index < 0) index = NamedChild(names.Field(left, "indices")); // C++ subscript_argument_list
            if (!FinalIndex(index, destination, capacity)) break;

            // A conditional zero write can precede an unconditional one in the same block.
            if (StraightLineBlock(assignment) == block && conditional.Covers(tree[assignment], tree[call])) return assignment;
        }
        return -1;
    }

    private bool FinalIndex(int n, SourceMatch destination, nuint capacity)
    {
        if (n < 0) return false;
        var text = tree.Text(n);
        if (tree.KindName(n) == "number_literal" && (text.Length == 1 || text[0] != '0') &&
            text.IndexOfAnyExceptInRange((byte)'0', (byte)'9') < 0) return Integer(text) == capacity - 1;
        if (tree.KindName(n) != "binary_expression" || !Operator(n, "-"u8)) return false;
        int right = names.Field(n, "right");
        return right >= 0 && tree.Text(right).SequenceEqual("1"u8) && IsSizeOf(names.Field(n, "left"), destination);
    }

    private int NamedChild(int node)
    {
        if (node < 0) return -1;
        int found = -1;
        for (int i = node + 1; i < tree[node].Next; i = tree[i].Next)
            if (tree[i].Named && !tree[i].Extra)
            {
                if (found >= 0) return -1;
                found = i;
            }
        return found;
    }

    private bool Operator(int node, ReadOnlySpan<byte> op)
    {
        int child = names.Field(node, "operator");
        return child >= 0 && tree.Text(child).SequenceEqual(op);
    }

    private bool SameName(int node, SourceMatch destination)
    {
        var loc = destination.Location;
        return node >= 0 && tree.KindName(node) == "identifier" &&
            tree.Text(node).SequenceEqual(source.Bytes.AsSpan(loc.Start.ByteOffset, loc.End.ByteOffset - loc.Start.ByteOffset));
    }

    private int Unwrap(int node)
    {
        while (node >= 0 && tree.KindName(node) == "parenthesized_expression") node = NamedChild(node);
        return node;
    }

    private bool IsSizeOf(int node, SourceMatch destination)
    {
        node = Unwrap(node);
        return node >= 0 && tree.KindName(node) == "sizeof_expression" && !names.Macro("sizeof", node) && SameName(Unwrap(names.Field(node, "value")), destination);
    }

    // C integer literals use octal for a leading zero. Overflow leaves the extent unknown.
    private static nuint? Integer(ReadOnlySpan<byte> text)
    {
        while (!text.IsEmpty && text[^1] is (byte)'U' or (byte)'u' or (byte)'L' or (byte)'l') text = text[..^1];
        if (text.StartsWith("+"u8)) text = text[1..];
        uint radix = 10;
        if (text.StartsWith("0x"u8) || text.StartsWith("0X"u8)) { radix = 16; text = text[2..]; }
        else if (text.Length > 1 && text[0] == '0') radix = 8;
        if (text.IsEmpty) return null;
        nuint value = 0;
        foreach (byte ch in text)
        {
            uint digit = ch switch
            {
                >= (byte)'0' and <= (byte)'9' => (uint)(ch - '0'),
                >= (byte)'a' and <= (byte)'f' => (uint)(ch - 'a' + 10),
                >= (byte)'A' and <= (byte)'F' => (uint)(ch - 'A' + 10),
                _ => uint.MaxValue
            };
            if (digit >= radix || value > (nuint.MaxValue - digit) / radix) return null;
            value = value * radix + digit;
        }
        return value;
    }
}
