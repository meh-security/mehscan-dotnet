namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string MultiplicationEngine = "tree-sitter c-family multiplication relationship";
    private static readonly string[] MultiplicationCwes = ["CWE-190", "CWE-680"];

    private void CollectFixedWidthMultiplication(int scope, FunctionSites sites)
    {
        int body = Field(scope, "body");
        foreach (var operation in sites.Calls)
        {
            if (!Applicable(operation.Node) || !MemoryCount(operation, out int count)) continue;
            var (extent, value) = AssignedValue(sites, count);
            int accumulator = Unwrap(value);
            if (Kind(accumulator) != "identifier" || !IntegerType(accumulator, out int type, out int declaration) ||
                Text(type) is not ("uint32_t" or "std::uint32_t") || Kind(declaration) != "declaration") continue;
            int init = LocalInitializer(sites, accumulator, requireStable: false, coversUse: false);
            if (init < 0) continue;
            var updates = sites.Changes.Where(change => change > init && change < extent &&
                SameLocal(Field(change, "left"), accumulator) && Applicable(change)).ToArray();
            if (updates.Length == 0 || updates.Any(n => !Is(Field(n, "operator"), "*="u8) || !Dominates(n, extent) || !Covers(n, extent))) continue;
            foreach (int update in updates)
            {
                int multiplier = Unwrap(Field(update, "right"));
                if (!Unsigned32Value(multiplier)) continue;
                int proof = Covers(declaration, update) ? MultiplicationGuard(body, sites, accumulator, multiplier, init, update) : -1;
                EmitMultiplication(operation, count, extent, update, declaration, Field(init, "value"), type, accumulator, multiplier, proof);
            }
        }
    }

    private bool MemoryCount(Call call, out int count)
    {
        count = -1;
        if (call.Name.TrimStart(':') is "memcpy" or "memmove" && StandardCopy(call, out _, out count)) return true;
        int slot = call.Name.TrimStart(':') switch { "malloc" => 0, "realloc" or "calloc" => 1, "memset" => 2, _ => -1 };
        if (slot < 0 || call.Args.Length != slot + 1 || GlobalApi(call).Length == 0) return false;
        count = call.Arg(slot);
        return true;
    }

    private int MultiplicationGuard(int body, FunctionSites sites, int accumulator, int multiplier, int initialized, int multiplication)
    {
        foreach (int branch in Within(body, "if_statement"))
        {
            if (branch <= initialized || !RejectGuard(branch, multiplication) || !Unchanged(sites, accumulator, branch, multiplication) ||
                !Unchanged(sites, multiplier, branch, multiplication) || !NoCallCanChange(sites, accumulator, branch, multiplication) ||
                !NoCallCanChange(sites, multiplier, branch, multiplication)) continue;
            int raw = Field(branch, "condition"), check = Unwrap(raw);
            if (!Is(Field(check, "operator"), "||"u8) || !ZeroTest(Field(check, "left"), multiplier)) continue;
            int comparison = Unwrap(Field(check, "right"));
            int ratio = CompareLimit(comparison, accumulator);
            if (!Is(Field(ratio, "operator"), "/"u8) || !SameLocal(Field(ratio, "right"), multiplier)) continue;
            if (Is32BitMaximum(Unwrap(Field(ratio, "left")))) return raw;
        }
        return -1;
    }

    private bool Is32BitMaximum(int node)
    {
        if (Unsigned(node, out ulong direct)) return direct == uint.MaxValue;
        if (Kind(node) != "identifier") return false;
        string name = Text(node);
        int definition = Names.BindingDeclaration(node, name);
        if (definition < 0) return name == "UINT32_MAX";
        return Kind(definition) == "preproc_def" && Available(definition).State == "always" &&
            Unsigned(Field(definition, "value"), out ulong value) && value == uint.MaxValue;
    }

    private bool ZeroTest(int test, int value, int depth = 0)
    {
        test = Unwrap(test);
        if (depth > 8) return false;
        if (Is(Field(test, "operator"), "||"u8))
            return ZeroTest(Field(test, "left"), value, depth + 1) || ZeroTest(Field(test, "right"), value, depth + 1);
        if (Kind(test) == "unary_expression" && Is(Field(test, "operator"), "!"u8))
            return SameLocal(Field(test, "argument"), value);
        if (!Is(Field(test, "operator"), "=="u8)) return false;
        int left = Unwrap(Field(test, "left")), right = Unwrap(Field(test, "right"));
        return SameLocal(left, value) && Is(right, "0"u8) || SameLocal(right, value) && Is(left, "0"u8);
    }

    private void EmitMultiplication(Call operation, int count, int extent, int update, int declaration, int initialValue,
        int type, int accumulator, int multiplier, int guard)
    {
        var source = Observe(declaration, "c-family-fixed-width-arithmetic-accumulator", "source", "integer_width_constraint", MultiplicationCwes,
            ["native", "fixed-width-accumulator"], MultiplicationEngine, [("accumulator", accumulator), ("initial_value", initialValue), ("type", type)]);
        var memory = Observe(update, "c-family-memory-relevant-multiplication", "sink", "arithmetic_multiplication", MultiplicationCwes,
            ["native", "memory-relevant-multiplication"], MultiplicationEngine, [("downstream_memory_operation", operation.Node),
             ("memory_extent_value", count), ("multiplication", update), ("multiplier", multiplier), ("extent_definition", extent)], [source.Id]);
        var proof = guard < 0 ? null : Observe(guard, "c-family-multiplication-overflow-validation", "validation", "multiplication_overflow_validation",
            MultiplicationCwes, ["native", "pre-multiplication-overflow-check"], MultiplicationEngine,
            [("accumulator", accumulator), ("guard", guard), ("multiplier", multiplier)], [memory.Id]);
        string state = proof == null ? "Unknown" : "Protected";
        PathStep[] steps = proof == null ? [Step("source", source), Step("sink", memory)] :
            [Step("source", source), Step("protection", proof), Step("sink", memory)];
        Paths.Add(new(FlowId(source, memory, state, steps), source.Id, memory.Id, memory.Capability, MultiplicationCwes, state.ToLowerInvariant(),
            steps, proof == null ? ["multiplication_range_not_proven"] : null, new("mehscan c-family multiplication relationship 1", 1),
            proof == null ? null : [proof.Id]));
    }
}
