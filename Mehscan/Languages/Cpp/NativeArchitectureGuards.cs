using AstGrep;
using System.Text;

namespace Mehscan;

internal sealed partial class NativeDocument
{
    private readonly record struct ArchitectureGuard(int Bound, int Rejection, int Maximum, int Flag);
    private readonly record struct SizeMacroProduct(string Operand, ulong Factor);
    private Dictionary<int, SizeMacroProduct?>? sizeMacroProducts;

    private ArchitectureGuard? FindArchitectureGuard(FunctionSites sites, int extent, int aligned, int computation)
    {
        int body = Field(Function(computation), "body");
        foreach (int branch in Within(body, "if_statement"))
        {
            if (branch <= aligned) continue;
            if (branch >= computation) break;
            if (!Applicable(branch) || !Covers(branch, computation) || !Dominates(branch, computation) ||
                !Inside(computation, Parent(branch)) || Inside(computation, branch) ||
                !StableDuring(sites, extent, branch, computation) || Field(branch, "alternative") >= 0) continue;
            int bound = Field(branch, "condition");
            int maximum = Unwrap(CompareLimit(Unwrap(bound), extent));
            if (!Is(Field(maximum, "operator"), "/"u8) || !ArchitectureMaximum(Unwrap(Field(maximum, "left")), out _)) continue;
            if (RejectsBeforeUse(branch, computation)) return new(bound, branch, maximum, -1);

            int badBranch = Field(branch, "consequence");
            foreach (int assignment in sites.Changes)
            {
                if (!Inside(assignment, badBranch) || !Is(Field(assignment, "operator"), "="u8) ||
                    Available(assignment).State != "always" || !Applicable(assignment) ||
                    tree.Ancestors(assignment).TakeWhile(n => n != badBranch).Any(n =>
                        Kind(n) is "if_statement" or "switch_statement" or "for_statement" or "while_statement" or "do_statement"))
                    continue;
                int value = Unwrap(Field(assignment, "right")), flag = Unwrap(Field(assignment, "left"));
                if (!IntegerType(flag, out _, out int declaration) || Flag(declaration, "volatile"u8) ||
                    !(Is(value, "1"u8) || Is(value, "true"u8))) continue;
                foreach (int rejection in Within(body, "if_statement"))
                {
                    if (rejection < tree[branch].Next) continue;
                    if (rejection >= computation) break;
                    if (!RejectsBeforeUse(rejection, computation) || !Dominates(branch, rejection) ||
                        !StableDuring(sites, flag, assignment, rejection)) continue;
                    int test = Unwrap(Field(rejection, "condition"));
                    if (!SameLocal(test, flag) && !(Is(Field(test, "operator"), "=="u8) &&
                        (SameLocal(Field(test, "left"), flag) && FlagValue(Field(test, "right")) ||
                         SameLocal(Field(test, "right"), flag) && FlagValue(Field(test, "left"))))) continue;
                    return new(bound, rejection, maximum, flag);
                }
            }
        }
        return null;

        bool FlagValue(int node) => Is(Unwrap(node), "1"u8) || Is(Unwrap(node), "true"u8);
    }

    private bool ProvesArchitectureExtent(int maximum, int macro, int extent, int sizeExpression, int allocationOperand)
    {
        bool volatileRead = false;
        if (!IntegerType(extent, out int sizeType, out int declaration) ||
            ScalarIntegerSignedness(sizeType, ref volatileRead) != false || volatileRead || Flag(declaration, "volatile"u8) ||
            Names.Macro("size_t", macro) || !ArchitectureMaximum(Unwrap(Field(maximum, "left")), out ulong reserve) ||
            !Unsigned(Unwrap(Field(maximum, "right")), out ulong denominator) ||
            !FixedOverhead(sizeExpression, macro, matchBinding: false, out ulong computationOverhead) ||
            !FixedOverhead(allocationOperand, extent, matchBinding: true, out ulong allocationOverhead) ||
            computationOverhead > reserve || allocationOverhead > reserve - computationOverhead) return false;

        var call = Site(macro);
        int definition = Names.BindingDeclaration(macro, call.Name);
        var products = sizeMacroProducts ??= [];
        if (!products.TryGetValue(definition, out var product))
            products.Add(definition, product = ReadSizeMacroProduct(Field(definition, "value")));
        if (product is not {} actual || actual.Factor != denominator) return false;
        var parameters = Children(Field(definition, "parameters")).ToArray();
        int slot = Array.FindIndex(parameters, p => Is(p, Encoding.UTF8.GetBytes(actual.Operand)));
        return parameters.Length == call.Args.Length && slot >= 0 && SameLocal(call.Arg(slot), extent);
    }

    private bool ArchitectureMaximum(int node, out ulong reserve)
    {
        reserve = 0;
        if (Is(Field(node, "operator"), "-"u8))
        {
            if (!Unsigned(Unwrap(Field(node, "right")), out reserve) || reserve > ushort.MaxValue) return false;
            node = Unwrap(Field(node, "left"));
        }
        if (Kind(node) != "identifier") return false;
        string name = Text(node);
        int definition = Names.BindingDeclaration(node, name);
        if (definition < 0) return name == "SIZE_MAX";
        if (Kind(definition) != "preproc_def" || Available(definition).State != "always") return false;
        string expansion = string.Concat(Text(Field(definition, "value")).Where(c => !char.IsWhiteSpace(c)));
        return expansion is "((size_t)-1)" or "(size_t)-1" or "(size_t)(-1)" or "((size_t)(-1))";
    }

    private bool FixedOverhead(int expression, int baseValue, bool matchBinding, out ulong extra, int depth = 0)
    {
        extra = 0;
        expression = Unwrap(expression);
        if (expression == baseValue || matchBinding && SameLocal(expression, baseValue)) return true;
        if (depth >= 4 || !Is(Field(expression, "operator"), "+"u8)) return false;
        int left = Unwrap(Field(expression, "left")), right = Unwrap(Field(expression, "right"));
        if (!Unsigned(right, out ulong amount)) (left, right) = (right, left);
        if (!Unsigned(right, out amount) || amount > ushort.MaxValue ||
            !FixedOverhead(left, baseValue, matchBinding, out ulong prior, depth + 1)) return false;
        extra = prior + amount;
        return true;
    }

    private SizeMacroProduct? ReadSizeMacroProduct(int definition)
    {
        if (definition < 0 || tree[definition].End - tree[definition].Start > 512) return null;
        var expansion = new SyntaxTree(tree.Language, Encoding.UTF8.GetBytes("size_t extent(void) { return " + Text(definition) + "; }"));
        if (expansion[0].HasError) return null;
        int function = OnlyNamed(0);
        int statement = OnlyNamed(expansion.Field(function, "body"));
        if (KindOf(statement) != "return_statement") return null;
        int product = Strip(OnlyNamed(statement));
        int op = expansion.Field(product, "operator");
        if (KindOf(product) != "binary_expression" || op < 0 || !expansion.Text(op).SequenceEqual("*"u8)) return null;
        int cast = Strip(expansion.Field(product, "left")), factor = Strip(expansion.Field(product, "right"));
        if (KindOf(cast) != "cast_expression") (cast, factor) = (factor, cast);
        int type = expansion.Field(cast, "type"), operand = Strip(expansion.Field(cast, "value"));
        if (KindOf(cast) != "cast_expression" || type < 0 || !expansion.Text(type).SequenceEqual("size_t"u8) ||
            KindOf(operand) != "identifier" || KindOf(factor) != "number_literal" ||
            !ParseIntegerLiteral(expansion.Text(factor), out ulong multiplier, out _) || multiplier is 0 or > ushort.MaxValue) return null;
        return new(Encoding.UTF8.GetString(expansion.Text(operand)), multiplier);

        int OnlyNamed(int node)
        {
            if (node < 0) return -1;
            int child = -1;
            foreach (int n in expansion.Children(node))
            {
                if (!expansion[n].Named || expansion[n].Extra) continue;
                if (child >= 0) return -1;
                child = n;
            }
            return child;
        }

        int Strip(int node)
        {
            while (KindOf(node) == "parenthesized_expression") node = OnlyNamed(node);
            return node;
        }

        string KindOf(int node) => node < 0 ? "" : expansion.KindName(node);
    }
}
