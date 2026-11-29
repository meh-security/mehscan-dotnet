namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string RequiredStateEngine = "tree-sitter c-family exceptional-state relationship";
    private static readonly string[] RequiredStateCwes = ["CWE-476", "CWE-754", "CWE-755"];
    private sealed record StateInitialization(string Type, string Member, int Store, int Failure, int Condition, int Terminator);
    private sealed record IndexedStateUse(string Name, int Arity, int Parameter, string Member, int Pointer, int Use);

    internal void CollectRequiredState(Func<string, string, string?> fromHeaders)
    {
        if (!HasText("->"u8) || !HasText("["u8) || !HasText("if"u8) || !HasText("alloc"u8)) return;
        var uses = FindIndexedStateUses().ToLookup(use => use.Name, StringComparer.Ordinal);
        if (uses.Count == 0) return;
        var initializations = FindRequiredInitializations(fromHeaders).ToLookup(init => (init.Type, init.Member));
        if (initializations.Count == 0) return;
        foreach (var sites in Scopes().Values)
            foreach (var call in sites.Calls)
            {
                if (!Applicable(call.Node)) continue;
                string? name = Names.OwnedProjectName(call.Node, call.Name, uses.Contains, types: false);
                if (name == null) continue;
                var matching = uses[name].Where(use => use.Arity == call.Args.Length).ToArray();
                if (matching is not [var use] || !TryStateMember(call.Arg(use.Parameter), out var member) ||
                    Text(member.Member) != use.Member || RecordType(member.Owner, fromHeaders) is not {} owner) continue;
                foreach (var init in initializations[(owner, use.Member)])
                    EmitRequiredState(call, member, use, init);
            }
    }

    private IEnumerable<IndexedStateUse> FindIndexedStateUses()
    {
        foreach (int function in Within(0, "function_definition"))
        {
            if (!Names.FreeFunctionName(function, out string name) || Available(function).State != "always") continue;
            int[] parameters = FunctionParameters(function);
            foreach (int value in Within(function, "subscript_expression"))
            {
                int node = Unwrap(Field(value, "argument"));
                int parameter = ParameterOf(parameters, node);
                if (parameter < 0 || Function(value) != function || !Applicable(value) ||
                    Kind(Field(parameters[parameter], "declarator")) is not ("pointer_declarator" or "array_declarator")) continue;
                yield return new(name, parameters.Length, parameter, Text(node), node, value);
                break;
            }
        }
    }

    private IEnumerable<StateInitialization> FindRequiredInitializations(Func<string, string, string?> fromHeaders)
    {
        foreach (var (function, sites) in Scopes())
        {
            int[] parameters = FunctionParameters(function);
            foreach (int store in sites.Changes)
            {
                if (!Is(Field(store, "operator"), "="u8) || !TryStateMember(Field(store, "left"), out var target) ||
                    !Applicable(store) || RecordType(target.Owner, fromHeaders) is not {} owner) continue;
                int value = WithoutCast(Field(store, "right"));
                if (Kind(value) != "call_expression" || !OwnershipApi(Site(value), "alloc")) continue;
                string member = Text(target.Member);
                int input = parameters.Select(p => DeclaratorNode(Field(p, "declarator")))
                    .FirstOrDefault(p => Kind(p) == "identifier" && Text(p) == member, -1);
                if (input < 0) continue;
                foreach (int check in Within(function, "if_statement"))
                {
                    if (check >= store) break;
                    if (!Applicable(check) || !Dominates(check, store) || !Covers(check, store) ||
                        !Unchanged(sites, input, check, store) || !Inside(store, Parent(check))) continue;
                    int condition = Field(check, "condition");
                    if (!RequiredInputMissing(condition, input)) continue;
                    int branch = Field(check, "consequence");
                    int terminal = ActiveConsequence(branch);
                    if (terminal < 0) continue;
                    int reporter = sites.Calls.FirstOrDefault(c => Inside(c.Node, branch) && Applicable(c.Node) &&
                        (c.Node == terminal || Dominates(c.Node, terminal)) && IsStateReporter(c)).Node;
                    if (reporter <= 0 && Kind(terminal) != "throw_statement") continue;
                    int terminator = Kind(terminal) == "call_expression" ? terminal : -1;
                    yield return new(owner, member, store, reporter <= 0 ? terminal : reporter, condition, terminator);
                    break;
                }
            }
        }
    }

    private bool RequiredInputMissing(int condition, int input, int depth = 0)
    {
        condition = Unwrap(condition);
        if (depth >= 6 || condition < 0) return false;
        if (Is(Field(condition, "operator"), "&&"u8))
            return RequiredInputMissing(Field(condition, "left"), input, depth + 1) ||
                RequiredInputMissing(Field(condition, "right"), input, depth + 1);
        if (Is(Field(condition, "operator"), "!"u8)) return SameLocal(Field(condition, "argument"), input);
        if (!Is(Field(condition, "operator"), "=="u8)) return false;
        int left = Unwrap(Field(condition, "left")), right = Unwrap(Field(condition, "right"));
        return SameLocal(left, input) && NullPointer(right) || SameLocal(right, input) && NullPointer(left);
    }

    private int ActiveConsequence(int branch)
    {
        int last = branch;
        if (Kind(branch) == "compound_statement")
        {
            last = -1;
            foreach (int node in Within(branch, "return_statement").Concat(Within(branch, "throw_statement"))
                .Concat(Within(branch, "expression_statement")).Order())
            {
                if (Ancestor(node, "compound_statement") != branch || !Applicable(node) || Available(node).State != "always" ||
                    tree.Ancestors(node).TakeWhile(n => n != branch).Any(n => Kind(n) is "if_statement" or "switch_statement")) continue;
                last = node;
                if (Kind(node) is "return_statement" or "throw_statement" || Kind(node) == "expression_statement" &&
                    Kind(SingleOperand(node)) == "call_expression" && IsFatalStateCall(Site(SingleOperand(node)))) break;
            }
        }
        if (Kind(last) is "return_statement" or "throw_statement") return Applicable(last) ? last : -1;
        if (Kind(last) != "expression_statement" || Kind(SingleOperand(last)) != "call_expression") return -1;
        var call = Site(SingleOperand(last));
        if (IsFatalStateCall(call)) return call.Node;
        // A source-defined report call can describe a failure without proving that the branch terminates.
        return IsStateReporter(call) ? last : -1;
    }

    private bool IsFatalStateCall(Call call) => call.Name is "abort" or "::abort" or "_Exit" or "exit" &&
        GlobalApi(call).Length != 0 || call.Name is "std::terminate" or "::std::terminate" && !Names.Macro("terminate", call.Node);

    private bool IsStateReporter(Call call)
    {
        if (IsFatalStateCall(call)) return true;
        string name = call.Name.TrimStart(':');
        return NativeCallIndex.Identifier(name) && !Names.Macro(name, call.Node) &&
            (name.StartsWith("report", StringComparison.Ordinal) || name.StartsWith("fatal", StringComparison.Ordinal) ||
                name.StartsWith("error", StringComparison.Ordinal)) &&
            call.Args.Any(node => Literals.Evaluate(node).Value is StringLiteral);
    }

    private void EmitRequiredState(Call call, StateMember target, IndexedStateUse use, StateInitialization init)
    {
        var origin = Observe(init.Failure, "c-family-required-state-initialization-failure", "source",
            "required_state_initialization", RequiredStateCwes, ["native", "required-member-initialization"], RequiredStateEngine,
            [("failure_check", init.Condition), ("failure_reporter", init.Failure), ("initializer", init.Store)]);
        var handoff = Observe(call.Arg(use.Parameter), "c-family-required-state-pointer-handoff", "resource", "state_pointer_handoff",
            RequiredStateCwes, ["native", "exact-member-to-pointer-parameter"], RequiredStateEngine,
            [("callee", call.Callee), ("member", target.Member), ("state_argument", call.Arg(use.Parameter))], [origin.Id]);
        var sink = Observe(use.Use, "c-family-handed-off-state-indexed-dereference", "sink", "state_dependent_dereference",
            RequiredStateCwes, ["native", "indexed-pointer-dereference"], RequiredStateEngine,
            [("state_parameter", use.Pointer), ("indexed_dereference", use.Use)], [handoff.Id]);
        var proof = init.Terminator < 0 ? null : Observe(init.Terminator, "c-family-fatal-state-invariant-validation", "validation",
            "fatal_state_invariant_validation", RequiredStateCwes, ["native", "terminating-failure-branch"], RequiredStateEngine,
            [("failure_check", init.Condition), ("terminator", init.Terminator)], [origin.Id]);
        string state = proof == null ? "Unknown" : "Protected";
        PathStep[] steps = proof == null ? [Step("source", origin), Step("alias", handoff), Step("sink", sink)] :
            [Step("source", origin), Step("protection", proof), Step("alias", handoff), Step("sink", sink)];
        Paths.Add(new(FlowId(origin, sink, state, steps), origin.Id, sink.Id, sink.Capability, RequiredStateCwes,
            state.ToLowerInvariant(), steps, proof == null ? ["recoverable_exception_can_leave_required_state_absent",
                "member_to_parameter_handoff_reaches_indexed_dereference"] : null,
            new("mehscan c-family exceptional-state relationship 1", 2), proof == null ? null : [proof.Id]));
    }
}
