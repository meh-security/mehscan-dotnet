using System.Globalization;

namespace Mehscan;

internal sealed partial class RustDocument
{
    private readonly record struct ChunkCaller(int Call, int Iterator, int MinimumLength);

    private bool CollectChunkCallerFacts(int operation, int parameter, int function, Dictionary<string, int> operands)
    {
        int requirement = RequiredLength(operation);
        if (requirement <= 0) return false;
        string name = Named(function, "name");
        if (name.Length == 0 || Ancestor(function, "impl_item") >= 0) return false;
        var parameters = Children(Field(function, "parameters")).Where(n => Kind(n) == "parameter").ToArray();
        int slot = Array.IndexOf(parameters, parameter);
        if (slot < 0) return false;

        List<ChunkCaller> supported = [];
        int callerCount = 0;
        foreach (int candidate in calls)
        {
            var call = Site(candidate);
            if (call.Method != name || call.Receiver >= 0 || FindFunction(call) != function) continue;
            callerCount++;
            var chunk = ChunkSource(call.Arg(slot));
            if (chunk.Iterator >= 0) supported.Add(new(candidate, chunk.Iterator, chunk.MinimumLength));
        }
        if (supported.Count == 0) return false;
        for (int i = 0; i < Math.Min(4, supported.Count); i++)
        {
            var caller = supported[i];
            string suffix = i.ToString("00", CultureInfo.InvariantCulture);
            operands["chunk_caller_" + suffix] = caller.Call;
            operands["chunk_iterator_" + suffix] = caller.Iterator;
        }
        if (Visibility(function).Length != 0 || supported.Count != callerCount || supported.Any(c => c.MinimumLength < requirement)) return false;

        // Every visible use of a closed private definition must be accounted for.
        // An out-of-line child module or macro use can introduce another caller.
        int scope = Scope(function);
        if (ChildModules(scope).Any(declaration => declaration.Body < 0)) return false;
        var references = Within(scope, "identifier").Where(n => Text(n) == name).Take(callerCount + 2).ToArray();
        return references.Length == callerCount + 1;
    }

    private int RequiredLength(int operation)
    {
        int index = Kind(operation) == "index_expression" ? Children(operation).Skip(1).FirstOrDefault(-1) :
            Site(Unwrap(Site(operation).Receiver)).Arg(0);
        if (Integer(index) is int offset && offset < int.MaxValue) return offset + 1;
        if (Kind(index) != "range_expression") return -1;
        int separator = tree.Children(index).FirstOrDefault(n => Kind(n) is ".." or "..=", -1);
        int end = Children(index).LastOrDefault(-1);
        if (separator < 0 || end < separator || Integer(end) is not {} limit || limit == int.MaxValue) return -1;
        return limit + (Kind(separator) == "..=" ? 1 : 0);
    }

    private int? Integer(int expression)
    {
        int node = ValueOrigin(expression);
        if (Kind(node) != "integer_literal") return null;
        var text = Text(node).Replace("_", "", StringComparison.Ordinal);
        int count = 0;
        while (count < text.Length && char.IsAsciiDigit(text[count])) count++;
        if (count < text.Length && text[count..] is not ("usize" or "u64" or "u32" or "u16" or "u8" or "i64" or "i32")) return null;
        return int.TryParse(text.AsSpan(0, count), NumberStyles.None, CultureInfo.InvariantCulture, out int value) ? value : null;
    }

    private (int Iterator, int MinimumLength) ChunkSource(int expression)
    {
        int n = ValueOrigin(expression);
        if (Kind(n) == "identifier" && Lookup(n, Text(n)) is { Value: >= 0 } binding &&
            Kind(binding.Site) == "for_expression" && Stable(binding, n))
            n = ValueOrigin(binding.Value);
        var iterator = Site(n);
        if (iterator.Method is not ("chunks" or "chunks_exact" or "rchunks" or "rchunks_exact") ||
            iterator.Arguments.Length != 1 || Integer(iterator.Arg(0)) is not (> 0 and var size) ||
            !ByteOperand(iterator.Receiver)) return (-1, 0);
        bool exact = iterator.Method is "chunks_exact" or "rchunks_exact";
        return (iterator.Node, exact ? size : 0);
    }

    private bool ByteOperand(int n)
    {
        int function = Function(n);
        if (Kind(function) != "function_item") return false;
        int parameter = ParameterOrigin(n, function, 0);
        int type = Field(parameter, "type");
        return Kind(type) == "reference_type" && ByteSlice(Field(type, "type")) ||
            ByteSlice(LocalTypeNode(n)) || Vector(Type(n)) && Text(LocalTypeNode(n)).EndsWith("<u8>", StringComparison.Ordinal);
    }

    private void CollectParserChain(int loop)
    {
        int body = Field(loop, "body"), function = Function(loop);
        if (body < 0 || Kind(function) != "function_item" || Reachable(loop).State == "unreachable") return;
        foreach (int update in Within(body, "assignment_expression"))
        {
            int cursor = Field(update, "left");
            if (Kind(cursor) != "identifier" || Lookup(cursor, Text(cursor)) is not {} binding) continue;
            int read = ValueOrigin(Field(update, "right"));
            if (Kind(read) != "index_expression") continue;
            var pieces = Children(read).ToArray();
            if (pieces is not [var input, var index] || !ByteOperand(input) || Kind(index) != "identifier" ||
                Lookup(index, Text(index)) != binding) continue;
            foreach (var growth in CallsIn(function))
            {
                if (!Inside(growth.Node, body) || growth.Method is not ("push" or "extend" or "extend_from_slice") ||
                    !Vector(Type(growth.Receiver)) || Kind(growth.Arg(0)) != "identifier" ||
                    Lookup(growth.Arg(0), Text(growth.Arg(0))) != binding) continue;
                Marker(update, "rust-input-chain-growth-review", Parser, Operands(("cursor_update", update), ("input_read", read),
                    ("growth", growth.Node), ("loop_definition", loop), ("parser_definition", function)), ["CWE-400", "CWE-834"],
                    "input-linked-parser-growth");
                return;
            }
        }
    }
}
