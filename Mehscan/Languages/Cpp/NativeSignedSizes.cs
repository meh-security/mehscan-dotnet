namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string SignedEngine = "tree-sitter c-family signed-size relationship";
    private static readonly string[] SignedCwes = ["CWE-195", "CWE-681"];

    private void CollectSignedSizes(int scope, FunctionSites sites)
    {
        int body = Field(scope, "body");
        foreach (var call in sites.Calls)
        {
            string name = call.Name.TrimStart(':');
            int arity = name switch
            {
                "malloc" => 1, "calloc" or "realloc" => 2,
                "memcpy" or "memmove" or "memset" or "bcopy" => 3, _ => 0
            };
            if (arity == 0 || call.Args.Length != arity || !Applicable(call.Node) ||
                (name is "memcpy" or "memmove" ? Names.CallName(call.Node, call.Callee) != name : GlobalApi(call) != name)) continue;
            int slot = name == "calloc" ? 0 : arity - 1;
            for (; slot < arity; slot++)
            {
                int extent = Unwrap(call.Arg(slot)), value = extent;
                bool implicitConversion = Kind(extent) == "identifier";
                if (Kind(extent) == "cast_expression" && IsSizeType(Field(extent, "type")))
                    value = Unwrap(Field(extent, "value"));
                else if (Kind(extent) == "call_expression")
                {
                    var cast = Site(extent);
                    if (cast.Args.Length != 1 || cast.Name is not ("static_cast<size_t>" or "static_cast<std::size_t>")) continue;
                    value = Unwrap(cast.Arg(0));
                }
                else if (!implicitConversion) continue;

                if (!IntegerType(value, out int type, out int declaration) || !SignedType(type, value, out int resolved, out int typedef) ||
                    !Covers(declaration, call.Node)) continue;
                int guard = FindNonnegativeGuard(sites, body, value, call.Node);
                EmitSignedSize(call, extent, value, resolved, typedef, guard, implicitConversion);
                break;
            }
        }
    }

    private bool IsSizeType(int type) => Text(type) is "size_t" or "std::size_t" or "::size_t";

    private bool SignedType(int type, int use, out int resolved, out int typedef, int depth = 0)
    {
        resolved = type;
        typedef = -1;
        string name = Text(type);
        if (depth >= 4 || name.Length == 0) return false;
        int binding = Names.BindingDeclaration(use, name);
        if (Kind(binding) is "class_specifier" or "struct_specifier") return false;
        if (name is "signed" or "signed int" or "int" or "short" or "short int" or "signed short" or "long" or "long int" or
            "long long" or "long long int" or "signed long" or "signed long long" or "ssize_t" or "ptrdiff_t" or
            "int8_t" or "int16_t" or "int32_t" or "int64_t" or "std::int8_t" or "std::int16_t" or "std::int32_t" or "std::int64_t") return true;
        if (Kind(binding) is not ("type_definition" or "alias_declaration") ||
            Kind(Field(binding, "declarator")) is "pointer_declarator" or "array_declarator" ||
            !SignedType(Field(binding, "type"), binding, out resolved, out _, depth + 1)) return false;
        typedef = binding;
        return true;
    }

    private int FindNonnegativeGuard(FunctionSites sites, int body, int value, int use)
    {
        foreach (int branch in Within(body, "if_statement"))
        {
            if (branch >= use) break;
            if (Function(branch) != Function(use) || !Applicable(branch) || !Covers(branch, use) ||
                Flow.At(use).State != "reachable" || !Unchanged(sites, value, branch, use) ||
                !NoCallCanChange(sites, value, branch, use)) continue;
            int condition = Field(branch, "condition");
            if (Inside(use, Field(branch, "consequence")) && SignedPredicate(condition, value, positive: true) ||
                RejectGuard(branch, use) && SignedPredicate(condition, value, positive: false)) return condition;
        }
        return -1;
    }

    private bool SignedPredicate(int condition, int value, bool positive, int depth = 0)
    {
        condition = Unwrap(condition);
        if (depth > 8 || Kind(condition) != "binary_expression") return false;
        int left = Unwrap(Field(condition, "left")), right = Unwrap(Field(condition, "right"));
        string op = Text(Field(condition, "operator"));
        if (op == (positive ? "&&" : "||"))
            return SignedPredicate(left, value, positive, depth + 1) || SignedPredicate(right, value, positive, depth + 1);
        if (SameLocal(right, value))
        {
            (left, right) = (right, left);
            op = op switch { "<" => ">", "<=" => ">=", ">" => "<", ">=" => "<=", _ => op };
        }
        if (!SameLocal(left, value)) return false;
        return positive ? Is(right, "0"u8) && op is ">" or ">=" :
            op == "<" && (Is(right, "0"u8) || Is(right, "1"u8)) || op == "<=" && (Is(right, "0"u8) || Is(right, "-1"u8));
    }

    private void EmitSignedSize(Call call, int extent, int value, int type, int typedef, int guard, bool implicitConversion)
    {
        string[] tags = implicitConversion ? ["native", "signed-to-unsigned-size", "signed-size:implicit-standard-count-conversion"] :
            ["native", "signed-to-unsigned-size"];
        var origin = Observe(extent, "c-family-signed-to-size-conversion", "source", "signed_size_conversion", SignedCwes, tags,
            SignedEngine, [("source_type", type), ("value", value), ("source_type_definition", typedef)]);
        origin.Captures["target_type"] = Match(extent) with { Text = "size_t" };
        var sink = Observe(call.Node, "c-family-signed-size-memory-operation", "sink", "signed_size_memory_operation", SignedCwes,
            ["native", guard < 0 ? "signed-size:negative-unproven" : "signed-size:nonnegative-proven"], SignedEngine,
            [("operation", call.Callee), ("extent", extent)], [origin.Id]);
        var protection = guard < 0 ? null : Observe(guard, "c-family-nonnegative-size-validation", "validation", "nonnegative_size_validation",
            SignedCwes, ["native", "pre-memory-use-rejection"], SignedEngine, [("validated_value", value), ("guard", guard)], [sink.Id]);
        string state = protection == null ? "Unknown" : "Protected";
        PathStep[] steps = protection == null ? [Step("source", origin), Step("sink", sink)] :
            [Step("source", origin), Step("protection", protection), Step("sink", sink)];
        Paths.Add(new(FlowId(origin, sink, state, steps), origin.Id, sink.Id, sink.Capability, SignedCwes, state.ToLowerInvariant(), steps,
            protection == null ? ["negative_signed_size_not_rejected"] : null, new("mehscan c-family signed-size relationship 1", 0),
            protection == null ? null : [protection.Id]));
    }
}
