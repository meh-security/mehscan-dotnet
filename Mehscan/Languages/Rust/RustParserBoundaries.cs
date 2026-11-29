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
        if (Kind(n) == "identifier")
        {
            if (Lookup(n, Text(n)) is not {} binding || !Stable(binding, n)) return (-1, 0);
            int parameters = Parent(binding.Site), closure = Parent(parameters);
            var map = Site(Parent(Parent(closure)));
            if (Kind(parameters) != "closure_parameters" || Kind(closure) != "closure_expression" || map.Method != "map" ||
                map.Arguments.Length != 1 || map.Arg(0) != closure || !Inside(expression, closure)) return (-1, 0);
            n = ValueOrigin(map.Receiver);
        }
        int guardLength = 0;
        var iterator = Site(n);
        if (iterator.Method == "filter")
        {
            if (iterator.Arguments.Length != 1 || ChunkGuardLength(iterator.Arg(0)) is not (> 0 and var minimum)) return (-1, 0);
            guardLength = minimum;
            iterator = Site(ValueOrigin(iterator.Receiver));
        }
        if (iterator.Method is not ("chunks" or "chunks_exact" or "rchunks" or "rchunks_exact") ||
            iterator.Arguments.Length != 1 || Integer(iterator.Arg(0)) is not (> 0 and var size) ||
            !ChunkByteOperand(iterator.Receiver)) return (-1, 0);
        bool exact = iterator.Method is "chunks_exact" or "rchunks_exact";
        return (iterator.Node, exact ? size : Math.Min(size, guardLength));
    }

    private int ChunkGuardLength(int closure)
    {
        if (Kind(closure) != "closure_expression" ||
            Children(Field(closure, "parameters")).Take(2).ToArray() is not [var parameter] || Kind(parameter) != "identifier")
            return 0;
        int comparison = Unwrap(Field(closure, "body"));
        if (Kind(comparison) != "binary_expression") return 0;
        string op = Named(comparison, "operator");
        int left = Field(comparison, "left"), right = Field(comparison, "right");
        if (op is "<=" or "<") (left, right) = (right, left);
        else if (op is not (">=" or ">")) return 0;
        var len = Site(Unwrap(left));
        int receiver = Unwrap(len.Receiver);
        if (len.Method != "len" || len.Arguments.Length != 0 || Kind(receiver) != "identifier" ||
            Lookup(receiver, Text(receiver))?.Name != parameter || Integer(right) is not (< int.MaxValue and var minimum)) return 0;
        return minimum + (op is ">" or "<" ? 1 : 0);
    }

    private bool ChunkByteOperand(int expression)
    {
        if (ByteOperand(expression)) return true;
        if (CallDefinition(Site(ValueOrigin(expression))) is not {} producer) return false;
        var doc = producer.Document;
        int type = doc.Field(producer.Node, "return_type");
        return Vector(doc.DeclaredType(type)) && doc.Text(doc.FirstTypeArgument(type)) == "u8";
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
        foreach (int statement in Children(body))
        {
            int update = UnwrapStatement(statement);
            if (Kind(update) != "assignment_expression") continue;
            int cursor = Field(update, "left");
            if (Kind(cursor) != "identifier" || Lookup(cursor, Text(cursor)) is not {} binding ||
                binding.Site >= loop || !Children(binding.Site).Any(n => Kind(n) == "mutable_specifier")) continue;
            int read = ValueOrigin(Field(update, "right"));
            if (Kind(read) != "index_expression" || Children(read).ToArray() is not [var table, var index] ||
                !SameBinding(index, cursor)) continue;
            int input = ParameterOrigin(table, function, 0);
            int type = Field(Field(input, "type"), "type");
            if (Kind(type) != "array_type" || Text(Children(type).FirstOrDefault(-1)) is not ("u8" or "u16" or "u32" or "u64" or "usize"))
                continue;
            var growth = CallsIn(function).FirstOrDefault(call => Parent(Parent(call.Node)) == body &&
                call.Method is "push" or "extend" or "extend_from_slice" && Vector(Type(call.Receiver)));
            if (growth.Arguments == null || BoundedChain(body, loop, cursor, growth.Node)) continue;
            Marker(growth.Node, "rust-input-chain-growth-review", Parser, Operands(("cursor_update", update), ("input_read", read),
                ("input_parameter", input), ("growth", growth.Node), ("loop_definition", loop),
                ("parser_definition", function)), ["CWE-400", "CWE-834"], "input-linked-parser-growth");
            return;
        }
    }


    private bool BoundedChain(int block, int loop, int cursor, int growth)
    {
        foreach (int statement in Children(block))
        {
            if (statement >= growth) break;
            int branch = UnwrapStatement(statement);
            if (Kind(branch) != "if_expression" ||
                Kind(UnwrapStatement(Children(Field(branch, "consequence")).FirstOrDefault(-1))) is not
                    ("break_expression" or "return_expression")) continue;
            int condition = Field(branch, "condition");
            if (Kind(condition) == "unary_expression" && tree.Text(condition).StartsWith("!"u8))
            {
                var insert = Site(Children(condition).FirstOrDefault(-1));
                int receiver = Unwrap(insert.Receiver);
                if (insert.Method == "insert" && SameBinding(insert.Arg(0), cursor) &&
                    Lookup(receiver, Text(receiver)) is { Value: >= 0 } set && set.Site < loop &&
                    Type(receiver) is "std::collections::HashSet" or "std::collections::BTreeSet" &&
                    !Within(block, "call_expression").Any(n => n != insert.Node && SameBinding(Site(n).Receiver, receiver)) &&
                    !writes.Any(n => Inside(n, block) && SameBinding(Field(n, "left"), receiver))) return true;
            }
            if (Kind(condition) != "binary_expression" || Named(condition, "operator") is not (">" or ">=")) continue;
            int counter = Field(condition, "left");
            if (Kind(counter) != "identifier" || SameBinding(counter, cursor) || Integer(Field(condition, "right")) == null ||
                Lookup(counter, Text(counter)) is not { Value: >= 0 } initial || initial.Site >= loop ||
                Integer(initial.Value) == null) continue;
            var updates = writes.Where(n => Inside(n, block) && SameBinding(Field(n, "left"), counter)).Take(2).ToArray();
            if (updates is [var step] && step < branch && Parent(Parent(step)) == block &&
                Kind(step) == "compound_assignment_expr" && Named(step, "operator") == "+=" &&
                Integer(Field(step, "right")) is > 0) return true;
        }
        return false;
    }
}
