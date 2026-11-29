namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string ArithmeticEngine = "tree-sitter c-family arithmetic relationship";
    private static readonly string[] DivideCwe = ["CWE-369"];
    private static readonly string[] DivisionCwes = ["CWE-369", "CWE-681"];

    private void CollectArithmetic()
    {
        if (!HasText("uint32_t"u8) && !HasText("unsigned"u8)) return;
        foreach (var (function, sites) in Scopes())
        {
            int body = Field(function, "body");
            foreach (int binding in sites.Initializers)
            {
                int local = Field(binding, "declarator"), cast = Unwrap(Field(binding, "value"));
                if (Kind(local) != "identifier" || Kind(cast) != "cast_expression") continue;
                int type = Field(cast, "type"), operand = Unwrap(Field(cast, "value"));
                if (!IsU32(type) || !IntegerType(operand, out int from, out _) ||
                    Text(from) is not ("size_t" or "std::size_t" or "uint64_t" or "std::uint64_t" or "unsigned long" or "unsigned long long" or "uintmax_t")) continue;
                foreach (int division in Within(body, "binary_expression"))
                {
                    int right = Unwrap(Field(division, "right"));
                    if (division <= binding || Function(division) != function || !Is(Field(division, "operator"), "/"u8) ||
                        !SameLocal(right, local) || !Applicable(division) || !Covers(cast, division) ||
                        !Dominates(cast, division) || !Unchanged(sites, local, binding, division)) continue;
                    EmitDivision(cast, operand, from, type, local, division, right, sites, body, binding);
                    break;
                }
            }
        }
    }

    private bool IsU32(int type)
    {
        int inner = Kind(type) == "type_descriptor" ? Field(type, "type") : type;
        return Text(inner) is "uint32_t" or "std::uint32_t" or "unsigned int" &&
            (Kind(type) != "type_descriptor" || Field(type, "declarator") < 0);
    }

    private bool IntegerType(int value, out int type, out int declaration)
    {
        type = declaration = -1;
        if (Kind(value) != "identifier") return false;
        string name = Text(value);
        declaration = Names.BindingDeclaration(value, name);
        if (declaration < 0) return false;
        int declarator = Field(declaration, "declarator");
        if (Kind(declarator) != "identifier") return false;
        if (Kind(declaration) == "init_declarator") declaration = Parent(declaration);
        if (Kind(declaration) is not ("declaration" or "parameter_declaration")) return false;
        type = Field(declaration, "type");
        return type >= 0;
    }

    private void EmitDivision(int cast, int operand, int from, int type, int local, int division, int right, FunctionSites sites, int body, int binding)
    {
        var value = Observe(cast, "c-family-wide-to-u32-narrowing", "source", "integer_narrowing", ["CWE-681"],
            ["native", "arithmetic"], ArithmeticEngine, [("result", local), ("source_type", from), ("target_type", type), ("value", operand)]);
        var use = Observe(division, "c-family-narrowed-divisor", "sink", "arithmetic_division", DivideCwe,
            ["native", "arithmetic"], ArithmeticEngine, [("divisor", right), ("narrowed_result", right)], [value.Id]);
        int guard = FindRejectingGuard(sites, body, local, binding, division, 0, zero: true);
        var check = guard < 0 ? null : Observe(guard, "c-family-narrowed-divisor-nonzero-validation", "validation", "nonzero_validation",
            DivideCwe, ["native", "exact-local-nonzero-guard"], ArithmeticEngine, [("divisor", right)], [use.Id]);
        string state = check == null ? "Unknown" : "Protected";
        PathStep[] steps = check == null ? [Step("source", value), Step("sink", use)] :
            [Step("source", value), Step("protection", check), Step("sink", use)];
        string[] reasons = check == null ? ["integer_range_before_conversion_not_proven", "converted_divisor_nonzero_invariant_unproven"] :
            ["integer_range_before_conversion_not_proven"];
        Paths.Add(new(FlowId(value, use, state, steps), value.Id, use.Id, use.Capability, DivisionCwes,
            state.ToLowerInvariant(), steps, reasons, new("mehscan c-family arithmetic relationship 1", 1), check == null ? null : [check.Id]));
    }

    private int FindRejectingGuard(FunctionSites sites, int body, int local, int after, int use, ulong minimum, bool zero = false)
    {
        foreach (int branch in Within(body, "if_statement"))
        {
            if (branch <= after || !RejectGuard(branch, use) || !Unchanged(sites, local, branch, use) ||
                !NoCallCanChange(sites, local, branch, use)) continue;
            int raw = Field(branch, "condition");
            int condition = Unwrap(raw);
            if (zero && Kind(condition) == "unary_expression" && Is(Field(condition, "operator"), "!"u8) &&
                SameLocal(Field(condition, "argument"), local)) return raw;
            if (Kind(condition) != "binary_expression") continue;
            int left = Unwrap(Field(condition, "left")), right = Unwrap(Field(condition, "right"));
            string op = Text(Field(condition, "operator"));
            if (SameLocal(right, local))
            {
                (left, right) = (right, left);
                op = op switch { ">" => "<", ">=" => "<=", _ => op };
            }
            if (!SameLocal(left, local) || !Unsigned(right, out ulong bound)) continue;
            if (zero && op == "==" && bound == 0 || !zero && (op == "<" && bound >= minimum || op == "<=" && bound >= minimum - 1)) return raw;
        }
        return -1;
    }

    private bool Rejects(int node)
    {
        while (Kind(node) == "compound_statement") node = Children(node).LastOrDefault(-1);
        return Kind(node) is "return_statement" or "throw_statement";
    }

    private bool Unsigned(int node, out ulong result) => ulong.TryParse(Text(node).AsSpan().Trim().TrimEnd("uU"),
        System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out result);
}
