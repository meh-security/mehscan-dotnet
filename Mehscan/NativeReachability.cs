using AstGrep;

namespace Mehscan;

internal sealed record Reachability(string State, string? Reason = null);

internal sealed class NativeReachability
{
    private static readonly Reachability Reachable = new("reachable");
    private static readonly Reachability Unknown = new("unknown");
    private static readonly Reachability AfterReturn = new("unreachable", "after_return");
    private static readonly Reachability AfterThrow = new("unreachable", "after_throw");
    private static readonly Reachability AfterBreak = new("unreachable", "after_break");
    private static readonly Reachability AfterContinue = new("unreachable", "after_continue");
    private static readonly Reachability AfterConditional = new("unreachable", "after_terminating_conditional");
    private static readonly Reachability FalseBranch = new("unreachable", "condition_always_false");
    private static readonly Reachability TrueBranch = new("unreachable", "condition_always_true");

    private readonly Reachability?[] states;
    public Reachability At(int node) => states[node] ?? Reachable;

    public NativeReachability(SyntaxTree tree, NativeCallIndex names, NativeLiterals literals)
    {
        states = new Reachability?[tree.Count];
        var exits = new Reachability?[tree.Count];
        var conditions = new bool?[tree.Count];
        var multipleEntry = new HashSet<int>();

        // In reverse preorder every child's exit is available before its parent's.
        for (int n = tree.Count - 1; n >= 0; n--)
        {
            string kind = tree.KindName(n);
            if (kind is "if_statement" or "for_statement" or "while_statement" or "conditional_expression")
                conditions[n] = NativeLiterals.Truth(literals.Evaluate(names.Field(n, "condition")));
            switch (kind)
            {
                case "return_statement": exits[n] = AfterReturn; break;
                case "throw_statement": exits[n] = AfterThrow; break;
                case "break_statement": exits[n] = AfterBreak; break;
                case "continue_statement": exits[n] = AfterContinue; break;
                case "compound_statement": case "else_clause":
                    for (int i = n + 1; i < tree[n].Next; i = tree[i].Next)
                        if (exits[i] != null) { exits[n] = exits[i]; break; }
                    break;
                case "if_statement":
                    var yes = Exit(names.Field(n, "consequence"));
                    var no = Exit(names.Field(n, "alternative"));
                    exits[n] = conditions[n] switch { true => yes, false => no, _ => yes != null && no != null ? AfterConditional : null };
                    break;
                case "goto_statement": case "labeled_statement":
                    MarkMultipleEntry(n);
                    break;
                case "case_statement":
                    // A case label nested inside a block or loop can bypass its lexical predecessors.
                    int parent = tree[n].Parent;
                    if (parent < 0 || tree.KindName(parent) != "compound_statement" || tree[parent].Parent < 0 ||
                        tree.KindName(tree[parent].Parent) != "switch_statement") MarkMultipleEntry(n);
                    break;
            }
        }

        // Propagate entry states in source order, consuming each sibling's exit once.
        for (int n = 0; n < tree.Count; n++)
        {
            string kind = tree.KindName(n);
            if (kind is "function_definition" or "lambda_expression")
                states[n] = multipleEntry.Contains(n) ? Unknown : null;
            var entry = states[n];
            bool sequence = kind is "compound_statement" or "case_statement";
            int parent = tree[n].Parent;
            bool switchBody = kind == "compound_statement" && parent >= 0 && tree.KindName(parent) == "switch_statement";
            for (int i = n + 1; i < tree[n].Next; i = tree[i].Next)
            {
                if (switchBody && tree.KindName(i) == "case_statement") entry = states[n];
                states[i] = entry;
                if (entry == null && conditions[n] is bool test)
                {
                    string? field = tree.FieldName(i);
                    if (!test && field is ("consequence" or "body")) states[i] = FalseBranch;
                    if (test && field == "alternative") states[i] = TrueBranch;
                }
                if (sequence && entry == null) entry = exits[i];
            }
        }

        Reachability? Exit(int n) => n >= 0 ? exits[n] : null;

        void MarkMultipleEntry(int n)
        {
            for (int parent = tree[n].Parent; parent >= 0; parent = tree[parent].Parent)
                if (tree.KindName(parent) is "lambda_expression" or "function_definition")
                {
                    multipleEntry.Add(parent);
                    break;
                }
        }
    }
}
