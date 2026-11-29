namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string RequiredStateEngine = "tree-sitter c-family exceptional-state relationship";
    private static readonly string[] RequiredStateCwes = ["CWE-476", "CWE-754", "CWE-755"];
    private sealed record StateInitialization(string Type, string Member, int Store, int Failure, int Condition, int Terminator);
    private sealed record IndexedStateFunction(NativeDocument Document, string Name, string Signature, int Function,
        bool FileLocal, int Arity, IndexedStateUse[] Uses);
    private readonly record struct IndexedStateUse(int Parameter, string Member, int Pointer, int Use);

    internal static void LinkRequiredState(NativeDocument?[] documents, NativeSourceProject project, Func<string, string, string?> fromHeaders)
    {
        var sources = documents.OfType<NativeDocument>()
            .Where(doc => doc.HasText("->"u8) && doc.HasText("if"u8) && doc.HasText("alloc"u8))
            .Select(doc => (Document: doc, Initializations: doc.FindRequiredInitializations(fromHeaders).ToArray()))
            .Where(entry => entry.Initializations.Length != 0).ToArray();
        if (sources.Length == 0) return;
        var index = documents.OfType<NativeDocument>().SelectMany(doc => doc.FindIndexedStateUses())
            .ToLookup(use => (use.Document.SyntaxLanguage, use.Name));
        if (index.Count == 0) return;
        var byPath = documents.OfType<NativeDocument>().ToDictionary(doc => doc.FullPath,
            OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        foreach (var (doc, initializations) in sources)
            doc.CollectRequiredState(index, project, initializations, fromHeaders,
                name => project.IncludedPaths(doc.FullPath).SelectMany(path => byPath[path].FunctionPrototypes(name)));
    }

    private void CollectRequiredState(ILookup<(AstGrep.Language Language, string Name), IndexedStateFunction> index,
        NativeSourceProject project, StateInitialization[] initializations, Func<string, string, string?> fromHeaders,
        Func<string, IEnumerable<string>> visiblePrototypes)
    {
        var initialized = initializations.ToLookup(init => (init.Type, init.Member));
        var prototypes = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        foreach (var sites in Scopes().Values)
            foreach (var call in sites.Calls)
            {
                if (!Applicable(call.Node)) continue;
                string? name = Names.OwnedProjectName(call.Node, call.Name, n => index.Contains((tree.Language, n)), types: false);
                if (name == null) continue;
                var definitions = index[(tree.Language, name)].Where(f => f.Document == this || !f.FileLocal).ToArray();
                if (definitions is not [var callee] || callee.Arity != call.Args.Length ||
                    callee.Document == this && callee.Function == Function(call.Node) ||
                    project.AmbiguousDefinition(callee.Document.FullPath, name)) continue;
                if (callee.Document != this)
                {
                    if (!prototypes.TryGetValue(name, out var signatures))
                        prototypes.Add(name, signatures = visiblePrototypes(name).ToHashSet(StringComparer.Ordinal));
                    if (!signatures.SetEquals([callee.Signature]) ||
                        !project.HasUniqueExternalStateDefinition(name, FullPath, callee.Document.FullPath)) continue;
                }
                foreach (var use in callee.Uses)
                {
                    if (!TryStateMember(call.Arg(use.Parameter), out var member) || Text(member.Member) != use.Member ||
                        RecordType(member.Owner, fromHeaders) is not {} owner) continue;
                    foreach (var init in initialized[(owner, use.Member)])
                        EmitRequiredState(call, member, callee.Document, use, init, FindHandoffGuard(sites, call, member));
                }
            }
    }

    private IEnumerable<IndexedStateFunction> FindIndexedStateUses()
    {
        if (!HasText("["u8)) yield break;
        foreach (int function in Within(0, "function_definition"))
        {
            if (!Names.FreeFunctionName(function, out string name) || Available(function).State != "always") continue;
            int[] parameters = FunctionParameters(function);
            if (!parameters.Any(p => Kind(Field(p, "declarator")) is "pointer_declarator" or "array_declarator")) continue;
            List<IndexedStateUse> uses = [];
            var sites = Scopes().GetValueOrDefault(function);
            foreach (int value in Within(function, "subscript_expression"))
            {
                int node = Unwrap(Field(value, "argument"));
                int parameter = ParameterOf(parameters, node);
                if (parameter < 0 || Function(value) != function || !Applicable(value) ||
                    Kind(Field(parameters[parameter], "declarator")) is not ("pointer_declarator" or "array_declarator") ||
                    (sites != null && !StableDuring(sites, node, parameters[parameter], value)) ||
                    uses.Any(use => use.Parameter == parameter)) continue;
                uses.Add(new(parameter, Text(node), node, value));
            }
            if (uses.Count != 0 && FunctionSignature(function, Field(function, "declarator")) is {} signature)
                yield return new(this, name, signature, function, FileLocalFunction(function), parameters.Length, [.. uses]);
        }
    }

    private int FindHandoffGuard(FunctionSites sites, Call handoff, StateMember target)
    {
        int body = Field(Function(handoff.Node), "body");
        foreach (int branch in Within(body, "if_statement"))
        {
            if (branch >= handoff.Node) break;
            int condition = Unwrap(Field(branch, "condition"));
            if (!RejectsBeforeUse(branch, handoff.Node) ||
                !StableDuring(sites, target.Owner, branch, handoff.Node)) continue;
            int left = Field(condition, "left"), right = Field(condition, "right");
            bool matches = Is(Field(condition, "operator"), "=="u8) &&
                (NullPointer(Unwrap(right)) && SameField(left) || NullPointer(Unwrap(left)) && SameField(right)) ||
                Is(Field(condition, "operator"), "!"u8) && SameField(Field(condition, "argument"));
            if (!matches || sites.Changes.Any(n => n > branch && n < handoff.Node && Applicable(n) &&
                SameField(Field(n, Kind(n) == "update_expression" ? "argument" : "left")))) continue;
            if (sites.Calls.Any(c => c.Node > branch && c.Node < handoff.Node && !Inside(c.Node, branch) && Applicable(c.Node) &&
                c.Args.Any(a => SameLocal(Unwrap(a), target.Owner) || SameField(a)))) continue;
            return branch;
        }
        return -1;

        bool SameField(int node) => TryStateMember(node, out var member) && SameStateMember(member, target);
    }

    private bool RejectsBeforeUse(int branch, int use) =>
        RejectGuard(branch, use) || Function(branch) == Function(use) && branch < use &&
        Applicable(branch) && Flow.At(use).State == "reachable" && Covers(branch, use) &&
        Dominates(branch, use) && Inside(use, Parent(branch)) && !Inside(use, branch) &&
        Field(branch, "alternative") < 0 && Kind(ActiveConsequence(Field(branch, "consequence"))) == "call_expression";

    private IEnumerable<StateInitialization> FindRequiredInitializations(Func<string, string, string?> fromHeaders)
    {
        foreach (var (function, sites) in Scopes())
        {
            int[] parameters = FunctionParameters(function);
            foreach (int store in sites.Changes)
            {
                if (!Is(Field(store, "operator"), "="u8) || !TryStateMember(Field(store, "left"), out var target) ||
                    !Applicable(store)) continue;
                int value = WithoutCast(Field(store, "right"));
                if (Kind(value) != "call_expression" || !OwnershipApi(Site(value), "alloc") ||
                    RecordType(target.Owner, fromHeaders) is not {} owner) continue;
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

    private bool IsFatalStateCall(Call call, int depth = 0)
    {
        string name = call.Name.TrimStart(':');
        if ((name == "abort" && call.Args.Length == 0 || name is "exit" or "_Exit" && call.Args.Length == 1) &&
            GlobalApi(call).Length != 0) return true;
        if (call.Name is "std::terminate" or "::std::terminate" && call.Args.Length == 0 &&
            !Names.Macro("std", call.Node) && !Names.Macro("terminate", call.Node) &&
            Names.BindingDeclaration(call.Node, "std") < 0) return true;
        if (depth >= 3 || !NativeCallIndex.Identifier(name) || Names.Macro(name, call.Node) ||
            Names.BindingDeclaration(call.Node, name) is not (>= 0 and var declaration) ||
            Kind(declaration) != "function_definition" || !Is(Field(declaration, "type"), "void"u8) ||
            Available(declaration).State != "always" || !WellFormed(declaration) ||
            !Names.FreeFunctionName(declaration, out _)) return false;
        int[] parameters = FunctionParameters(declaration);
        int arity = parameters is [var parameter] && Is(parameter, "void"u8) ? 0 : parameters.Length;
        if (arity != call.Args.Length) return false;
        int statement = SingleOperand(Field(declaration, "body"));
        int target = SingleOperand(statement);
        return Kind(statement) == "expression_statement" && Kind(target) == "call_expression" &&
            Applicable(target) && IsFatalStateCall(Site(target), depth + 1);
    }

    private bool IsStateReporter(Call call)
    {
        if (IsFatalStateCall(call)) return true;
        string name = call.Name.TrimStart(':');
        return NativeCallIndex.Identifier(name) && !Names.Macro(name, call.Node) &&
            (name.StartsWith("report", StringComparison.Ordinal) || name.StartsWith("fatal", StringComparison.Ordinal) ||
                name.StartsWith("error", StringComparison.Ordinal)) &&
            call.Args.Any(node => Literals.Evaluate(node).Value is StringLiteral);
    }

    private void EmitRequiredState(Call call, StateMember target, NativeDocument consumer, IndexedStateUse use, StateInitialization init, int handoffGuard)
    {
        var origin = Observe(init.Failure, "c-family-required-state-initialization-failure", "source",
            "required_state_initialization", RequiredStateCwes, ["native", "required-member-initialization"], RequiredStateEngine,
            [("failure_check", init.Condition), ("failure_reporter", init.Failure), ("initializer", init.Store)]);
        var handoff = Observe(call.Arg(use.Parameter), "c-family-required-state-pointer-handoff", "resource", "state_pointer_handoff",
            RequiredStateCwes, ["native", "exact-member-to-pointer-parameter"], RequiredStateEngine,
            [("callee", call.Callee), ("member", target.Member), ("state_argument", call.Arg(use.Parameter))], [origin.Id]);
        var sink = consumer.Observe(use.Use, "c-family-handed-off-state-indexed-dereference", "sink", "state_dependent_dereference",
            RequiredStateCwes, ["native", "indexed-pointer-dereference"], RequiredStateEngine,
            [("state_parameter", use.Pointer), ("indexed_dereference", use.Use)], [handoff.Id]);
        var proofs = new List<CallEvidence>(2);
        if (init.Terminator >= 0) proofs.Add(Observe(init.Terminator, "c-family-fatal-state-invariant-validation", "validation",
            "fatal_state_invariant_validation", RequiredStateCwes, ["native", "terminating-failure-branch"], RequiredStateEngine,
            [("failure_check", init.Condition), ("terminator", init.Terminator)], [origin.Id]));
        if (handoffGuard >= 0) proofs.Add(Observe(handoffGuard, "c-family-fatal-state-invariant-validation", "validation",
            "fatal_state_invariant_validation", RequiredStateCwes, ["native", "terminating-handoff-guard"], RequiredStateEngine,
            [("failure_check", Field(handoffGuard, "condition")), ("terminator", Field(handoffGuard, "consequence"))], [handoff.Id]));
        string state = proofs.Count == 0 ? "Unknown" : "Protected";
        PathStep[] steps = [Step("source", origin), .. proofs.Select(proof => Step("protection", proof)), Step("alias", handoff), Step("sink", sink)];
        consumer.Paths.Add(new(FlowId(origin, sink, state, steps), origin.Id, sink.Id, sink.Capability, RequiredStateCwes,
            state.ToLowerInvariant(), steps, proofs.Count == 0 ? ["recoverable_exception_can_leave_required_state_absent",
                "member_to_parameter_handoff_reaches_indexed_dereference"] : null,
            new("mehscan c-family exceptional-state relationship 1", 2), proofs.Count == 0 ? null : [.. proofs.Select(e => e.Id)]));
    }
}
