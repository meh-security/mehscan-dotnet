namespace Mehscan;

internal sealed partial class NativeDocument
{
    private Dictionary<int, Call>? uniqueExtentCallers;

    private OperandFact[]? DescribeExtentOperands(int use, ReadOnlySpan<(string Role, int Operand)> operands)
    {
        int function = Function(use);
        if (function < 0) return null;
        if (Kind(function) == "lambda_expression")
            return [new("extent", "operand_boundary", Locate(function), "lambda", ["nested_callable_binding"])];

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var facts = new List<OperandFact>();
        foreach (var (role, expression) in operands)
        {
            int node = Unwrap(expression);
            if (Kind(node) == "identifier") Describe(role, node);
            else if (role == "extent_computation")
                foreach (int name in Within(node, "identifier"))
                    if (!tree.Ancestors(name).TakeWhile(parent => parent != node).Any(parent =>
                        Kind(parent) is "field_expression" or "call_expression" or "sizeof_expression"))
                        Describe(role, name);
        }
        return facts.Count == 0 ? null : [.. facts];

        void Describe(string role, int operand)
        {
            string name = Text(operand);
            if (!seen.Add(name)) return;
            bool volatileRead = false;
            if (!IntegerType(operand, out int type, out int declaration) ||
                !Inside(declaration, function) || !WellFormed(declaration) || Available(declaration).State == "excluded" ||
                ScalarIntegerSignedness(type, ref volatileRead) == null)
            {
                Boundary(function, "unique_scalar_declaration");
                return;
            }
            if (tree[declaration].End - tree[declaration].Start > 512)
            {
                Boundary(declaration, "bounded_scalar_declaration");
                return;
            }
            facts.Add(new(role, "native_operand_declaration", Locate(declaration), name,
                ["effective_type_width_and_conversion", "value_at_operation", "preprocessor_configuration"]));
            if (Kind(declaration) != "parameter_declaration") return;
            int change = ExtentParameterBoundary(operand, declaration, use);
            if (change >= 0)
            {
                Boundary(change, "parameter_mutation_or_escape");
                return;
            }
            var callers = uniqueExtentCallers ??= IndexExtentCallers();
            if (!callers.TryGetValue(function, out var caller))
            {
                Boundary(declaration, "unique_direct_file_local_caller");
                return;
            }
            int[] parameters = FunctionParameters(function);
            int slot = Array.IndexOf(parameters, declaration);
            if (slot < 0 || caller.Args.Length != parameters.Length)
            {
                Boundary(caller.Node, "exact_caller_argument_slots");
                return;
            }
            facts.Add(new(role, "local_call_argument", Locate(caller.Arg(slot)), name,
                ["argument_conversion", "caller_preconditions_and_reachability", "preprocessor_and_dispatch_identity"]));

            void Boundary(int node, string check) => facts.Add(new(role, "operand_boundary", Locate(node), name, [check]));
        }
    }

    private int ExtentParameterBoundary(int operand, int declaration, int use)
    {
        int function = Function(operand);
        for (int n = tree[declaration].Next; n < use; n++)
        {
            string kind = Kind(n);
            if (kind is not ("assignment_expression" or "update_expression" or "pointer_expression" or "call_expression") ||
                Function(n) != function || !Applicable(n)) continue;
            int subject = kind switch
            {
                "assignment_expression" => Field(n, "left"),
                "call_expression" => Field(n, "arguments"),
                "pointer_expression" when !Is(Field(n, "operator"), "&"u8) => -1,
                _ => Field(n, "argument")
            };
            if (SameLocal(subject, operand) || Within(subject, "identifier").Any(id => SameLocal(id, operand))) return n;
        }
        return -1;
    }

    private Dictionary<int, Call> IndexExtentCallers()
    {
        var names = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (int function in Within(0, "function_definition"))
        {
            int declarator = Field(function, "declarator"), name = Field(declarator, "declarator");
            if (Parent(function) != 0 || Kind(declarator) != "function_declarator" || Kind(name) != "identifier" ||
                !FileLocalFunction(function) || !Applicable(function)) continue;
            if (!names.TryAdd(Text(name), function)) names[Text(name)] = -1;
        }
        var callers = new Dictionary<int, Call>();
        if (names.Count == 0) return callers;
        foreach (int reference in Within(0, "identifier"))
        {
            string name = Text(reference);
            if (!names.TryGetValue(name, out int function) || function < 0 ||
                reference == Field(Field(function, "declarator"), "declarator")) continue;
            int call = Parent(reference);
            if (Kind(call) != "call_expression" || Field(call, "function") != reference ||
                Inside(call, function) || Names.Macro(name, call) || Function(call) < 0 || !Applicable(call) ||
                !callers.TryAdd(function, Site(call)))
            {
                callers.Remove(function);
                names[name] = -1;
            }
        }
        return callers;
    }
}
