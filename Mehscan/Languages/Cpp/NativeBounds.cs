namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string RegionEngine = "tree-sitter c-family destination-region relationship";
    private static readonly string[] RegionCwes = ["CWE-787", "CWE-122", "CWE-1284"];
    private readonly record struct Axis(int Offset, int Limit, int Width, int Original, int Guard);
    private readonly record struct Clamp(int Condition, int Assignment);

    private void CollectDestinationRegions(int scope, FunctionSites sites)
    {
        int body = Field(scope, "body");
        foreach (var call in sites.Calls)
        {
            if (call.Name.TrimStart(':') != "freerdp_image_copy_no_overlap" || call.Args.Length != 14 || GlobalApi(call).Length == 0 ||
                !Applicable(call.Node)) continue;
            if (FindAxis(call, sites, body, 3, 5) is not {} x || FindAxis(call, sites, body, 4, 6) is not {} y) continue;
            var quantity = Observe(x.Original, "c-family-image-copy-region-quantity", "source", "input_quantity", RegionCwes,
                ["native", "image-copy", "destination-region"], RegionEngine, [("copy_width", x.Original), ("copy_height", y.Original)]);
            var limit = Observe(x.Limit, "c-family-image-copy-destination-region", "resource", "domain_limit_computation", RegionCwes,
                ["native", "image-copy", "authoritative-destination-region"], RegionEngine,
                [("destination_width", x.Limit), ("destination_height", y.Limit), ("x_offset", x.Offset), ("y_offset", y.Offset)]);
            var protection = CheckClamp(call, sites, body, x) is {} width && CheckClamp(call, sites, body, y) is {} height ?
                Observe(width.Condition, "c-family-image-copy-region-validation", "validation", "domain_limit_validation", RegionCwes,
                    ["native", "image-copy", "both-axes-bounded"], RegionEngine,
                    [("x_bound", width.Condition), ("x_clamp", width.Assignment), ("y_bound", height.Condition), ("y_clamp", height.Assignment)]) : null;
            var sink = Observe(call.Callee, "c-family-image-copy-operation", "sink", "count_controlled_memory_operation", RegionCwes,
                ["native", "image-copy", "destination-region-write"], RegionEngine,
                [("operation", call.Node), ("applied_width", x.Width), ("applied_height", y.Width)], [quantity.Id, limit.Id]);
            string state = protection == null ? "Unknown" : "Protected";
            PathStep[] steps = protection == null ? [Step("source", quantity), Step("sink", sink)] :
                [Step("source", quantity), Step("protection", protection), Step("sink", sink)];
            string[] reasons = protection == null ? ["copy_region_may_exceed_destination_extent", "both_destination_axes_not_proven_before_write"] :
                ["destination_storage_contract_requires_confirmation"];
            Paths.Add(new(FlowId(quantity, sink, state, steps), quantity.Id, sink.Id, sink.Capability, RegionCwes, state.ToLowerInvariant(),
                steps, reasons, new("mehscan c-family destination-region relationship 1", 1), protection == null ? null : [protection.Id]));
        }
    }

    private Axis? FindAxis(Call call, FunctionSites sites, int body, int offsetSlot, int widthSlot)
    {
        int offset = call.Arg(offsetSlot), width = call.Arg(widthSlot);
        if (Kind(offset) != "identifier" || Kind(width) != "identifier") return null;
        foreach (int branch in Within(body, "if_statement"))
        {
            if (branch >= call.Node) break;
            if (!RejectGuard(branch, call.Node)) continue;
            int condition = Unwrap(Field(branch, "condition"));
            int limit = CompareLimit(condition, offset);
            if (Kind(limit) != "identifier" || !Unchanged(sites, offset, branch, call.Node) ||
                !Unchanged(sites, limit, branch, call.Node)) continue;
            int init = LocalInitializer(sites, width, requireStable: false);
            int original = Unwrap(Field(init, "value"));
            return new(offset, limit, width, Kind(original) == "identifier" ? original : width, branch);
        }
        return null;
    }

    private int CompareLimit(int condition, int value)
    {
        if (Kind(condition) != "binary_expression") return -1;
        int left = Unwrap(Field(condition, "left")), right = Unwrap(Field(condition, "right"));
        int op = Field(condition, "operator");
        if (Is(op, ">"u8) && SameLocal(left, value)) return right;
        if (Is(op, "<"u8) && SameLocal(right, value)) return left;
        return -1;
    }

    private bool RejectGuard(int branch, int use) => Function(branch) == Function(use) && branch < use &&
        Applicable(branch) && Flow.At(branch).State == "reachable" && Flow.At(use).State == "reachable" &&
        Covers(branch, use) && Dominates(branch, use) && Inside(use, Parent(branch)) &&
        !Inside(use, branch) && Field(branch, "alternative") < 0 && RejectsBefore(Field(branch, "consequence"), use);

    private bool RejectsBefore(int branch, int use)
    {
        while (Kind(branch) == "compound_statement") branch = Children(branch).LastOrDefault(-1);
        if (Kind(branch) is "return_statement" or "throw_statement") return Applicable(branch);
        if (Kind(branch) is not ("break_statement" or "continue_statement") || !Applicable(branch)) return false;
        bool exitsSwitch = Kind(branch) == "break_statement";
        foreach (int owner in tree.Ancestors(branch))
            if (Kind(owner) is "for_statement" or "while_statement" or "do_statement" or "for_range_loop" ||
                exitsSwitch && Kind(owner) == "switch_statement")
                return Inside(use, owner);
        return false;
    }

    private Clamp? CheckClamp(Call call, FunctionSites sites, int body, Axis axis)
    {
        int init = LocalInitializer(sites, axis.Width, requireStable: false);
        if (init < 0 || !SameLocal(Field(init, "value"), axis.Original) ||
            !Unsigned32Value(axis.Offset) || !Unsigned32Value(axis.Original) || !Unsigned32Value(axis.Limit)) return null;
        foreach (int branch in Within(body, "if_statement"))
        {
            if (branch <= Math.Max(axis.Guard, init)) continue;
            if (branch >= call.Node) break;
            if (!Applicable(branch) || !Covers(branch, call.Node) || !Dominates(branch, call.Node) ||
                !Inside(call.Node, Parent(branch)) || Inside(call.Node, branch) || Field(branch, "alternative") >= 0) continue;
            int raw = Field(branch, "condition"), condition = Unwrap(raw);
            if (!Is(Field(condition, "operator"), ">"u8) || !SameLocal(Field(condition, "right"), axis.Limit)) continue;
            int sum = Unwrap(Field(condition, "left"));
            if (!Is(Field(sum, "operator"), "+"u8)) continue;
            int left = Unwrap(Field(sum, "left")), right = Unwrap(Field(sum, "right"));
            if (!(WidenedOffset(left, axis.Offset) && SameLocal(right, axis.Original) ||
                  WidenedOffset(right, axis.Offset) && SameLocal(left, axis.Original))) continue;

            int statement = Field(branch, "consequence");
            if (Kind(statement) == "compound_statement") statement = SingleOperand(statement);
            int assignment = SingleOperand(statement);
            int value = Unwrap(Field(assignment, "right"));
            if (Kind(assignment) != "assignment_expression" || !Is(Field(assignment, "operator"), "="u8) ||
                !SameLocal(Field(assignment, "left"), axis.Width) || !Is(Field(value, "operator"), "-"u8) ||
                !SameLocal(Field(value, "left"), axis.Limit) || !SameLocal(Field(value, "right"), axis.Offset) ||
                !Unchanged(sites, axis.Width, init, assignment) || !Unchanged(sites, axis.Width, assignment, call.Node) ||
                !Unchanged(sites, axis.Original, init, call.Node) ||
                !NoCallCanChange(sites, axis.Width, assignment, call.Node)) continue;
            return new(raw, assignment);
        }
        return null;
    }

    private bool Unsigned32Value(int value)
    {
        if (!IntegerType(value, out int type, out int declaration) || Flag(declaration, "volatile"u8)) return false;
        for (int depth = 0; depth < 4 && type >= 0; depth++)
        {
            string name = Text(type);
            int alias = Names.BindingDeclaration(type, name);
            if (Kind(alias) is "class_specifier" or "struct_specifier") return false;
            if (name is "unsigned" or "unsigned int" or "uint32_t" or "std::uint32_t" or "uint16_t" or "uint8_t") return true;
            if (Kind(alias) is not ("type_definition" or "alias_declaration") ||
                Kind(Field(alias, "declarator")) is "pointer_declarator" or "array_declarator") return false;
            type = Field(alias, "type");
        }
        return false;
    }

    private bool WidenedOffset(int node, int offset)
    {
        if (Kind(node) == "cast_expression")
            return Text(Field(node, "type")) is "uint64_t" or "std::uint64_t" or "unsigned long long" &&
                SameLocal(Field(node, "value"), offset);
        if (!Is(Field(node, "operator"), "*"u8)) return false;
        int left = Unwrap(Field(node, "left")), right = Unwrap(Field(node, "right"));
        return WideOne(left) && SameLocal(right, offset) || WideOne(right) && SameLocal(left, offset);
    }

    private bool WideOne(int node) => Text(node) is "1ull" or "1ULL" or "1LLU" or "1llu";

    private const string RemainingEngine = "tree-sitter c-family remaining-input relationship";
    private const string RemainingPathEngine = "mehscan c-family remaining-input relationship 1";
    private static readonly string[] RemainingCwes = ["CWE-190", "CWE-125"];

    private void CollectRemainingInput(int scope, FunctionSites sites)
    {
        int body = Field(scope, "body");
        foreach (int guard in Within(body, "if_statement"))
        {
            if (Function(guard) != scope || !Applicable(guard) || !Rejects(Field(guard, "consequence"))) continue;
            int expression = Unwrap(Field(guard, "condition"));
            int condition = expression, separateCursorCheck = -1;
            if (Is(Field(expression, "operator"), "||"u8))
            {
                separateCursorCheck = Unwrap(Field(expression, "left"));
                condition = Unwrap(Field(expression, "right"));
            }
            if (!Is(Field(condition, "operator"), ">"u8)) continue;
            int left = Unwrap(Field(condition, "left")), right = Unwrap(Field(condition, "right"));
            bool wrapping = Is(Field(left, "operator"), "+"u8);
            int length, cursor, total;
            if (wrapping)
            {
                cursor = Unwrap(Field(left, "left"));
                length = Unwrap(Field(left, "right"));
                total = right;
                if (!DecodedLength(sites, length)) (cursor, length) = (length, cursor);
            }
            else
            {
                if (!Is(Field(right, "operator"), "-"u8)) continue;
                length = left;
                total = Unwrap(Field(right, "left"));
                cursor = Unwrap(Field(right, "right"));
            }
            if (Kind(cursor) != "identifier" || Kind(total) != "identifier" || !DecodedLength(sites, length)) continue;

            foreach (var read in sites.Calls)
            {
                if (read.Node < tree[guard].Next || tree[read.Node].Start - tree[guard].End >= 16_384 ||
                    !RejectGuard(guard, read.Node) || !Applicable(read.Node) || !ReadsExtent(read, cursor, length) ||
                    !Unchanged(sites, cursor, guard, read.Node) || !Unchanged(sites, length, guard, read.Node)) continue;
                bool effective = !wrapping && (SameLocal(CompareLimit(separateCursorCheck, cursor), total) ||
                    CursorWithinTotal(sites, body, cursor, total, guard));
                EmitRemaining(read, guard, condition, cursor, length, total, wrapping, effective);
                break;
            }
        }
    }

    private bool DecodedLength(FunctionSites sites, int length)
    {
        int declaration = LocalInitializer(sites, length);
        int value = Unwrap(Field(declaration, "value"));
        if (Kind(value) == "cast_expression") value = Unwrap(Field(value, "value"));
        if (Kind(value) != "call_expression") return false;
        string name = Text(Field(value, "function")).ToLowerInvariant();
        return (name.Contains("decode", StringComparison.Ordinal) || name.Contains("read", StringComparison.Ordinal) ||
                name.Contains("parse", StringComparison.Ordinal) || name.Contains("load", StringComparison.Ordinal) || name.Contains("get", StringComparison.Ordinal)) &&
            (name.Contains("len", StringComparison.Ordinal) || name.Contains("int", StringComparison.Ordinal) ||
             name.Contains("8", StringComparison.Ordinal) || name.Contains("16", StringComparison.Ordinal) ||
             name.Contains("32", StringComparison.Ordinal) || name.Contains("64", StringComparison.Ordinal));
    }

    private bool ReadsExtent(Call call, int cursor, int length)
    {
        if (StandardCopy(call, out int from, out int count)) return SameLocal(count, length) && CursorOffset(from, cursor);
        string terminal = call.Name.Split("::", StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? "";
        if (terminal is not ("CopyFrom" or "ReadBuffer" or "AddNameToString")) return false;
        return call.Args.Any(a => SameLocal(a, length)) && call.Args.Any(a => CursorOffset(a, cursor));
    }

    private bool CursorOffset(int operand, int cursor)
    {
        operand = Unwrap(operand);
        return Is(Field(operand, "operator"), "+"u8) && SameLocal(Field(operand, "right"), cursor) &&
            Kind(Unwrap(Field(operand, "left"))) == "identifier";
    }

    private void EmitRemaining(Call call, int guard, int condition, int cursor, int length, int total, bool wrapping, bool effective)
    {
        var source = Observe(condition, "c-family-decoded-input-extent", "source", "decoded_input_extent", RemainingCwes,
            ["native", "decoded-extent-and-cursor-boundary", wrapping ? "bounds-arithmetic:wrapping-addition" : "bounds-arithmetic:subtraction-form"],
            RemainingEngine, [("decoded_extent", length), ("cursor", cursor), ("authoritative_extent", total), ("bounds_comparison", condition)]);
        var validation = Observe(guard, "c-family-remaining-input-validation", "validation", "remaining_input_validation", RemainingCwes,
            ["native", effective ? "effective-remaining-input-subtraction-check" : wrapping ?
                "ineffective-wrapping-addition-check" : "subtraction-check-without-cursor-bound", "pre-read-rejection"], RemainingEngine,
            [("decoded_extent", length), ("cursor", cursor), ("authoritative_extent", total), ("rejection", guard)], [source.Id]);
        var sink = Observe(call.Node, "c-family-remaining-input-read", "sink", "remaining_input_read", RemainingCwes,
            ["native", "remaining-input-sensitive-read", effective ? "remaining-input:validated" : "remaining-input:wrapping-check"],
            RemainingEngine, [("decoded_extent", length), ("source_cursor", cursor), ("buffer_operation", call.Node)], [source.Id, validation.Id],
            operandFacts: DescribeExtentOperands(call.Node, [("decoded_extent", length), ("source_cursor", cursor), ("authoritative_extent", total)]));
        Relationship(source, sink, RemainingCwes, RemainingPathEngine,
            wrapping ? "offset_plus_extent_check_can_wrap_before_comparison" : "cursor_lower_bound_for_remaining_extent_unproven",
            effective ? validation : null, effective ? null : [Step("ineffective_protection", validation)], keySuffix: "\0CWE-125", depth: 1);
    }
}
