namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private static bool Callable(string kind) => kind is "method_declaration" or "constructor_declaration" or
        "local_function_statement" or "lambda_expression";
    private static bool Sequence(string kind) => kind is "block" or "switch_section" or "switch_body" or "switch_block";
    private readonly Dictionary<int, string?> exits = [];

    private string? Termination(int n)
    {
        if (n < 0) return null;
        if (exits.TryGetValue(n, out var cached)) return cached;
        System.Runtime.CompilerServices.RuntimeHelpers.EnsureSufficientExecutionStack();
        string kind = Kind(n);
        string? reason = kind switch
        {
            "return_statement" => "after_return", "throw_statement" => "after_throw", "break_statement" => "after_break",
            "continue_statement" => "after_continue", _ => null
        };
        if (Sequence(kind) || kind == "else_clause")
            reason = Termination(Named(n).LastOrDefault(i => Kind(i) != "comment", -1));
        else if (kind == "if_statement")
        {
            int yes = tree.Field(n, "consequence"), no = tree.Field(n, "alternative");
            reason = Literal(tree.Field(n, "condition")).Value switch
            {
                BooleanLiteral b => Termination(b.Value ? yes : no),
                _ => Termination(yes) != null && Termination(no) != null ? "after_terminating_conditional" : null
            };
        }
        return exits[n] = reason;
    }

    private Reachability Reach(int n)
    {
        bool uncertain = false;
        for (int child = n, parent = tree[n].Parent; parent >= 0 && !Callable(Kind(child)); child = parent, parent = tree[child].Parent)
        {
            if (Kind(parent) == "if_statement" && Literal(tree.Field(parent, "condition")).Value is BooleanLiteral branch)
            {
                if (!branch.Value && child == tree.Field(parent, "consequence")) return new("unreachable", "condition_always_false");
                if (branch.Value && child == tree.Field(parent, "alternative")) return new("unreachable", "condition_always_true");
            }
            if (!Sequence(Kind(parent))) continue;
            foreach (int sibling in Named(parent))
            {
                if (sibling >= child) break;
                if (Kind(sibling) == "goto_statement") uncertain = true;
                else if (Termination(sibling) is {} reason) return new("unreachable", reason);
            }
        }
        return uncertain ? new("unknown") : Reachable;
    }
}
