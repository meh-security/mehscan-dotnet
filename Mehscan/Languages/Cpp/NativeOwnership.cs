namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string HeapEngine = "tree-sitter c-family local-heap-lifetime relationship";
    private static readonly string[] HeapCwe = ["CWE-401"];

    private (int Site, int Local)? AssignedLocal(int expression)
    {
        int value = expression;
        for (int p = Parent(expression); p >= 0; p = Parent(p))
        {
            if (Kind(p) is "parenthesized_expression" or "cast_expression" or "argument_list" or "initializer_list" ||
                Kind(p) == "conditional_expression" && (Field(p, "consequence") == value || Field(p, "alternative") == value))
            {
                value = p;
                continue;
            }
            if (Kind(p) == "init_declarator" && Field(p, "value") == value &&
                DeclaratorNode(Field(p, "declarator")) is >= 0 and var local) return (p, local);
            if (Kind(p) == "assignment_expression" && Field(p, "right") == value && Is(Field(p, "operator"), "="u8) &&
                Field(p, "left") is var left && Kind(left) == "identifier") return (p, left);
            break;
        }
        return null;
    }

    private int DeclaratorNode(int node)
    {
        while (node >= 0)
        {
            if (Kind(node) == "identifier") return node;
            int child = Field(node, "declarator");
            node = child < 0 && Kind(node) is "reference_declarator" or "parenthesized_declarator"
                ? Children(node).FirstOrDefault(n => Kind(n) != "type_qualifier", -1) : child;
        }
        return -1;
    }

    private void CollectHeapLifetime(FunctionSites sites)
    {
        foreach (var allocation in sites.Calls)
        {
            int arity = allocation.Name.TrimStart(':') switch
            {
                "malloc" or "strdup" => 1, "calloc" or "realloc" or "aligned_alloc" or "strndup" => 2, _ => 0
            };
            if (arity == 0 || allocation.Args.Length != arity || GlobalApi(allocation).Length == 0 || !Applicable(allocation.Node) ||
                AssignedLocal(allocation.Node) is not {} binding) continue;
            int function = Function(allocation.Node);
            int body = Field(function, "body");
            var releases = sites.Calls.Where(c => c.Node > binding.Site && c.Name.TrimStart(':') == "free" && c.Args.Length == 1 &&
                SameLocal(binding.Local, c.Arg(0)) && GlobalApi(c).Length != 0 && Applicable(c.Node)).ToArray();
            var normal = releases.LastOrDefault(c => IsFunctionCleanup(c.Node, body) && Covers(allocation.Node, c.Node));
            if (normal.Args == null || sites.Changes.Any(update => update > binding.Site && update < normal.Node &&
                !OppositeBranches(allocation.Node, update) && Applicable(update) &&
                SameLocal(binding.Local, Field(update, Kind(update) == "update_expression" ? "argument" : "left")))) continue;

            foreach (int exit in Within(body, "return_statement"))
            {
                if (exit <= binding.Site || exit >= normal.Node || Function(exit) != function || !Applicable(exit) ||
                    !Covers(allocation.Node, exit) || OppositeBranches(allocation.Node, exit) || GuardedNullExit(exit, binding.Local) ||
                    SameLocal(Children(exit).FirstOrDefault(-1), binding.Local) ||
                    !tree.Ancestors(exit).TakeWhile(n => n != body).Any(n => Kind(n) is "if_statement" or "switch_statement")) continue;
                int block = Ancestor(exit, "compound_statement");
                var before = releases.LastOrDefault(c => c.Node < exit && Ancestor(c.Node, "compound_statement") == block &&
                    IsStraightStatement(c.Node, block) && Dominates(c.Node, exit) && Covers(c.Node, exit) &&
                    !OppositeBranches(allocation.Node, c.Node));
                if (sites.Changes.Any(n => n > binding.Site && n < exit && Applicable(n) && !OppositeBranches(allocation.Node, n) &&
                    !OppositeBranches(n, exit) && Kind(Field(n, "left")) is "field_expression" or "subscript_expression" &&
                    SameLocal(Field(n, "right"), binding.Local))) continue;

                int failingCall = -1;
                bool escaped = false;
                foreach (var c in sites.Calls.Where(c => c.Node > binding.Site && c.Node < exit && !OppositeBranches(allocation.Node, c.Node) &&
                        !OppositeBranches(c.Node, exit) && c.Name.TrimStart(':') != "free" &&
                        c.Args.Any(a => SameLocal(a, binding.Local))))
                {
                    if (BorrowsTokenizerBuffer(c, binding.Local)) continue;
                    if (AssignedLocal(c.Node) is {} result && !SameLocal(result.Local, binding.Local) &&
                        GuardedNullExit(exit, result.Local) && Dominates(c.Node, exit) && Covers(c.Node, exit) &&
                        Unchanged(sites, result.Local, result.Site, exit))
                        failingCall = c.Node;
                    else if (before.Args == null) { escaped = true; break; }
                }
                if (escaped) continue;

                var origin = Observe(binding.Site, "c-family-local-heap-allocation", "source", "local_heap_allocation", HeapCwe,
                    ["native", "local-heap-allocation"], HeapEngine, [("local", binding.Local), ("allocation", allocation.Node)]);
                var release = Observe(normal.Node, "c-family-local-heap-deallocation", "sink", "local_heap_deallocation", HeapCwe,
                    ["native", "same-function-release-contract"], HeapEngine, [("local", normal.Arg(0)), ("contract_release", normal.Node)], [origin.Id]);
                var protection = before.Args == null ? null : Observe(before.Node, "c-family-early-exit-deallocation", "validation",
                    "early_exit_deallocation", HeapCwe, ["native", "same-block-release-before-return"], HeapEngine,
                    [("local", before.Arg(0)), ("early_release", before.Node), ("early_exit", exit)], [release.Id]);
                PathStep[]? openSteps = null;
                if (protection == null)
                {
                    openSteps = [new("ineffective_protection", Locate(exit), null, "early return bypasses contract release")];
                    if (failingCall >= 0)
                        openSteps = [..openSteps, new("assignment", Locate(failingCall), null, "check whether the failing callee assumes ownership")];
                }
                Relationship(origin, release, HeapCwe, "mehscan c-family local-heap-lifetime relationship 1",
                    failingCall < 0 ? "early_exit_bypasses_same_scope_heap_release" : "ownership_transfer_on_failing_callee_unproven", protection,
                    openSteps, keyPrefix: $"{tree[exit].Start}\0");
            }
        }
    }

    private bool BorrowsTokenizerBuffer(Call call, int local) =>
        call.Args.Length == 3 && call.Name is ("strtok_r" or "::strtok_r") && SameLocal(call.Arg(0), local) &&
        !SameLocal(call.Arg(1), local) && !SameLocal(call.Arg(2), local) && GlobalApi(call) == "strtok_r";

    private bool OppositeBranches(int first, int second)
    {
        foreach (int branch in tree.Ancestors(first))
        {
            if (Kind(branch) is "function_definition" or "lambda_expression") break;
            if (Kind(branch) is not ("if_statement" or "conditional_expression") || !Inside(second, branch)) continue;
            int yes = Field(branch, "consequence"), no = Field(branch, "alternative");
            if (Inside(first, yes) && Inside(second, no) || Inside(first, no) && Inside(second, yes)) return true;
        }
        return false;
    }

    private bool IsStraightStatement(int node, int block) => Kind(Parent(node)) == "expression_statement" && Parent(Parent(node)) == block;

    private bool IsFunctionCleanup(int node, int body)
    {
        if (Kind(Parent(node)) != "expression_statement") return false;
        int statement = Parent(Parent(node));
        while (Kind(statement) == "labeled_statement") statement = Parent(statement);
        return statement == body;
    }

    private bool GuardedNullExit(int exit, int local)
    {
        int branch = Ancestor(exit, "if_statement");
        if (branch < 0 || !Inside(exit, Field(branch, "consequence"))) return false;
        int condition = Unwrap(Field(branch, "condition"));
        if (Kind(condition) == "unary_expression" && Is(Field(condition, "operator"), "!"u8))
            return SameLocal(Field(condition, "argument"), local);
        if (Kind(condition) != "binary_expression" || !Is(Field(condition, "operator"), "=="u8)) return false;
        int left = Unwrap(Field(condition, "left")), right = Unwrap(Field(condition, "right"));
        return SameLocal(left, local) && NullPointer(right) || SameLocal(right, local) && NullPointer(left);
    }

    private bool NullPointer(int node) => Is(node, "0"u8) || Is(node, "NULL"u8) || Is(node, "nullptr"u8);

    private const string OwnershipEngine = "tree-sitter c++ allocation-ownership relationship";
    private const string OwnershipPathEngine = "mehscan c++ allocation-ownership relationship 1";
    private static readonly string[] OwnershipCwe = ["CWE-762"];
    private readonly record struct RawAllocation(int Node, int Site, int Local, bool Array);

    private void CollectCppOwnership()
    {
        if (HasText("make_unique"u8)) CollectCppFactoryOwners();
        if (!HasText("new"u8)) return;
        foreach (var (function, sites) in Scopes())
        {
            int body = Field(function, "body");
            var allocations = new Dictionary<int, List<RawAllocation>>();
            for (int n = body + 1; body >= 0 && n < tree[body].Next; n++)
            {
                if (Kind(n) is not ("new_expression" or "delete_expression" or "init_declarator" or "declaration") ||
                    Function(n) != function || !Applicable(n)) continue;
                switch (Kind(n))
                {
                    case "new_expression":
                        if (!OrdinaryNew(n) || AssignedLocal(n) is not {} assignment) break;
                        bool array = Within(n, "new_declarator").Any();
                        int declaration = Parent(assignment.Site);
                        if (UniqueOwner(declaration) is bool owner)
                            EmitCppOwner(new(n, assignment.Site, assignment.Local, array), declaration, assignment.Local, owner, -1);
                        else if (Kind(declaration) != "declaration" || !Text(Field(declaration, "type")).Contains("unique_ptr", StringComparison.Ordinal))
                        {
                            int binding = Names.BindingPosition(assignment.Local, Text(assignment.Local));
                            if (binding < 0) break;
                            if (!allocations.TryGetValue(binding, out var previous)) allocations.Add(binding, previous = []);
                            previous.Add(new(n, assignment.Site, assignment.Local, array));
                        }
                        break;
                    case "delete_expression":
                        int target = Children(n).LastOrDefault(-1);
                        if (FindRawAllocation(allocations, sites, target, n) is {} raw)
                            EmitCppDelete(raw, n, target, tree.Children(n).Any(c => Kind(c) == "["));
                        break;
                    case "init_declarator":
                        int ownerDeclaration = Parent(n);
                        if (UniqueOwner(ownerDeclaration) is not bool family ||
                            DeclaratorNode(Field(n, "declarator")) is not (>= 0 and var ownerLocal)) break;
                        int value = Field(n, "value");
                        if (Kind(value) is "argument_list" or "initializer_list") value = SingleOperand(value);
                        if (FindRawAllocation(allocations, sites, value, n) is {} transfer)
                            EmitCppOwner(transfer, ownerDeclaration, ownerLocal, family, value);
                        break;
                    case "declaration":
                        // With a single bare argument the grammar may parse direct
                        // initialization as a function declarator. Require a visible
                        // value binding from the exact allocation before using it.
                        if (UniqueOwner(n) is not bool directFamily) break;
                        int declarator = Field(n, "declarator");
                        if (Kind(declarator) != "function_declarator") break;
                        int parameter = SingleOperand(Field(declarator, "parameters"));
                        int operand = Field(parameter, "type");
                        int name = Field(declarator, "declarator");
                        if (Kind(name) == "identifier" && Field(parameter, "declarator") < 0 &&
                            FindRawAllocation(allocations, sites, operand, n) is {} direct)
                            EmitCppOwner(direct, n, name, directFamily, operand);
                        break;
                }
            }
        }
    }

    private void CollectCppFactoryOwners()
    {
        foreach (int call in Within(0, "call_expression"))
        {
            int callee = Field(call, "function");
            int template = callee;
            while (Kind(template) == "qualified_identifier") template = Field(template, "name");
            if (Kind(template) != "template_function" || !Is(Field(template, "name"), "make_unique"u8) ||
                !ApplicableFactoryCall(call, callee) || !Names.StandardTemplate(callee, "make_unique")) continue;
            int type = Children(Field(template, "arguments")).FirstOrDefault(-1);
            if (Kind(type) != "type_descriptor") continue;
            bool array = Kind(Field(type, "declarator")) == "abstract_array_declarator";
            var (site, owner) = FactoryOwner(call, callee);
            EmitCppOwner(new(call, site, owner, array), site, owner, array, -1);
        }
    }

    private bool ApplicableFactoryCall(int call, int callee)
    {
        if (!WellFormed(call))
        {
            // The template determines the allocation family. Preprocessor arms
            // inside the arguments can leave an error in an otherwise bounded call.
            if (!recovered || tree[callee].HasError || tree[callee].Missing || Function(call) < 0) return false;
            int arguments = Field(call, "arguments");
            if (Kind(arguments) != "argument_list") return false;
            var text = tree.Text(arguments);
            if (text.Length < 2 || text[0] != '(' || text[^1] != ')') return false;
        }
        return Available(call).State != "excluded" && Flow.At(call).State != "unreachable";
    }

    private (int Site, int Owner) FactoryOwner(int call, int callee)
    {
        int value = call;
        for (int parent = Parent(value); parent >= 0; parent = Parent(value))
        {
            string kind = Kind(parent);
            if (kind == "init_declarator" && Field(parent, "value") == value &&
                DeclaratorNode(Field(parent, "declarator")) is >= 0 and var local) return (parent, local);
            if (kind == "assignment_expression" && Is(Field(parent, "operator"), "="u8) && Field(parent, "right") == value)
            {
                int owner = Unwrap(Field(parent, "left"));
                if (Kind(owner) is "identifier" or "field_expression" or "subscript_expression") return (parent, owner);
            }
            if (kind != "parenthesized_expression" &&
                !(kind == "conditional_expression" && (Field(parent, "consequence") == value || Field(parent, "alternative") == value)) &&
                !(kind is "argument_list" or "initializer_list" && Kind(Parent(parent)) == "init_declarator" && SingleOperand(parent) == value)) break;
            value = parent;
        }
        // The factory creates a unique owner even when its result is consumed by another call.
        return (call, callee);
    }

    private bool OrdinaryNew(int node)
    {
        int placement = Field(node, "placement");
        return placement < 0 || Is(placement, "(std::nothrow)"u8);
    }

    private bool? UniqueOwner(int declaration)
    {
        if (Kind(declaration) != "declaration") return null;
        int node = Field(declaration, "type");
        if (node < 0 || tree.Text(node).IndexOf("unique_ptr"u8) < 0 || !Names.StandardTemplate(node, "unique_ptr")) return null;
        var type = Text(node).AsSpan().Trim();
        int start = type.IndexOf('<');
        int depth = 0;
        for (int i = start; i < type.Length; i++)
        {
            if (type[i] == '<') depth++;
            else if (type[i] == '>') depth--;
            else if (type[i] == ',' && depth == 1) return null;
            if (depth == 0) return type[..i].TrimEnd().EndsWith("[]", StringComparison.Ordinal);
        }
        return null;
    }

    private RawAllocation? FindRawAllocation(Dictionary<int, List<RawAllocation>> candidates, FunctionSites sites, int use, int operation)
    {
        if (Kind(use) is not ("identifier" or "type_identifier") ||
            !candidates.TryGetValue(Names.BindingPosition(use, Text(use)), out var values)) return null;
        for (int i = values.Count - 1; i >= 0; i--)
        {
            var value = values[i];
            if (!Covers(value.Node, operation) || !Dominates(value.Node, operation) ||
                !Unchanged(sites, use, value.Site, operation)) continue;
            if (Within(Function(operation), "delete_expression").Any(n => n > value.Node && n < operation &&
                SameLocal(Children(n).LastOrDefault(-1), use) && Applicable(n))) return null;
            return value;
        }
        return null;
    }

    private int SingleOperand(int node)
    {
        using var children = Children(node).GetEnumerator();
        if (!children.MoveNext()) return -1;
        int only = children.Current;
        return children.MoveNext() ? -1 : only;
    }

    private CallEvidence CppAllocation(RawAllocation raw)
    {
        var item = Observe(raw.Node, "cpp-local-new-allocation", "source", "cpp_heap_allocation", OwnershipCwe,
            ["native", "cpp-new-allocation"], OwnershipEngine, [("allocation", raw.Node), ("local", raw.Local)]);
        item.Captures["allocation_family"] = Match(raw.Node) with { Text = raw.Array ? "array" : "scalar" };
        return item;
    }

    private CallEvidence CppFamily(int site, bool array, CallEvidence sink)
    {
        var proof = Observe(site, "cpp-allocation-family-validation", "validation", "cpp_allocation_family_validation", OwnershipCwe,
            ["native", "exact-scalar-array-family-match"], OwnershipEngine, [], [sink.Id]);
        proof.Captures["matched_family"] = Match(site) with { Text = array ? "array" : "scalar" };
        return proof;
    }

    private void EmitCppDelete(RawAllocation raw, int site, int local, bool array)
    {
        var origin = CppAllocation(raw);
        var sink = Observe(site, "cpp-local-delete-release", "sink", "cpp_heap_deallocation", OwnershipCwe,
            ["native", "cpp-delete-release"], OwnershipEngine, [("local", local), ("release", site)], [origin.Id]);
        sink.Captures["deallocation_family"] = Match(site) with { Text = array ? "array" : "scalar" };
        Relationship(origin, sink, OwnershipCwe, OwnershipPathEngine, "delete_family_differs_from_allocated_new_form",
            raw.Array == array ? CppFamily(site, array, sink) : null);
    }

    private void EmitCppOwner(RawAllocation raw, int declaration, int local, bool array, int transfer)
    {
        var origin = CppAllocation(raw);
        var sink = Observe(declaration, "cpp-standard-unique-owner", "sink", "cpp_raii_owner", OwnershipCwe,
            ["native", "standard-unique-owner"], OwnershipEngine, [("owner", local), ("owner_declaration", declaration)], [origin.Id]);
        sink.Captures["owner_family"] = Match(declaration) with { Text = array ? "array" : "scalar" };
        var handoff = transfer < 0 ? null : Observe(declaration, "cpp-raw-to-unique-ownership-transfer", "validation", "cpp_ownership_transfer",
            OwnershipCwe, ["native", "raw-to-unique-owner-transfer"], OwnershipEngine, [("raw_local", transfer), ("transfer", declaration)], [origin.Id]);
        Relationship(origin, sink, OwnershipCwe, OwnershipPathEngine, "unique_owner_family_differs_from_allocated_new_form",
            raw.Array == array ? CppFamily(declaration, array, sink) : null, handoff == null ? null : [Step("assignment", handoff)]);
    }
}
