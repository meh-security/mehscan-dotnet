namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string DomainEngine = "tree-sitter c-family domain-bound relationship";
    private static readonly string[] DomainCwes = ["CWE-1284", "CWE-805"];

    private void CollectDomainLimits(int scope, FunctionSites sites)
    {
        if (!Within(scope, "conditional_expression").Any()) return;
        foreach (var sink in sites.Calls)
        {
            if (!Applicable(sink.Node) || !MemoryCount(sink, out int extent) ||
                !Is(Field(Unwrap(extent), "operator"), "*"u8)) continue;
            foreach (int count in ProductFactors(extent).Select(WithoutCast))
            {
                if (!ScalarInteger(count, out int declaration, out bool volatileRead) || volatileRead ||
                    Kind(declaration) != "parameter_declaration") continue;
                var limits = sites.Initializers.Concat(sites.Changes).Where(n => n < sink.Node && Applicable(n))
                    .Select(n => (Site: n, Value: Unwrap(Field(n, Kind(n) == "init_declarator" ? "value" : "right"))))
                    .Where(x => Kind(x.Value) == "conditional_expression");
                foreach (var (site, value) in limits)
                {
                    if (!Dominates(site, sink.Node) || !Covers(site, sink.Node)) continue;
                    int name = Field(site, Kind(site) == "init_declarator" ? "declarator" : "left");
                    if (!ScalarInteger(name, out _, out _) || !Unchanged(sites, name, site, sink.Node)) continue;
                    int yes = Unwrap(Field(value, "consequence")), no = Unwrap(Field(value, "alternative"));
                    int fixedMax = IsFixedDomainLimit(yes) ? yes : IsFixedDomainLimit(no) ? no : -1;
                    if (fixedMax < 0 || !HasStateOperand(fixedMax == yes ? no : yes)) continue;
                    int definition = Kind(site) == "init_declarator" ? Parent(site) : site;
                    TraceDomainChecks(scope, sites, sink, count, extent, name, site, definition, value, fixedMax);
                }
            }
        }
    }

    private int WithoutCast(int node)
    {
        node = Unwrap(node);
        return Kind(node) == "cast_expression" ? Unwrap(Field(node, "value")) : node;
    }

    private bool HasStateOperand(int node) => Kind(node) is "field_expression" or "subscript_expression" ||
        Within(node, "field_expression").Any() || Within(node, "subscript_expression").Any();

    private bool IsFixedDomainLimit(int node)
    {
        if (Kind(node) == "number_literal") return true;
        string name = Text(node);
        return Kind(node) == "identifier" && name.Any(char.IsAsciiLetterUpper) &&
            name.All(c => char.IsAsciiLetterUpper(c) || char.IsAsciiDigit(c) || c == '_') &&
            Names.BindingDeclaration(node, name) is var binding && Kind(binding) is "" or "preproc_def" or "enumerator";
    }

    private void TraceDomainChecks(int scope, FunctionSites sites, Call sink, int count, int extent, int name, int site, int definition, int formula, int fixedMax)
    {
        int block = Ancestor(sink.Node, "compound_statement");
        foreach (int check in Within(block, "if_statement"))
        {
            if (check >= sink.Node) break;
            if (check <= site || Function(check) != scope || Ancestor(check, "compound_statement") != block ||
                !WellFormed(check) || Flow.At(check).State != "reachable" || Inside(sink.Node, check) ||
                !Dominates(check, sink.Node) || Field(check, "alternative") >= 0 || !Rejects(Field(check, "consequence")) ||
                !Unchanged(sites, count, check, sink.Node) || !NoCallCanChange(sites, count, check, sink.Node)) continue;
            foreach (int test in Disjuncts(Field(check, "condition")))
            {
                int left = Unwrap(Field(test, "left")), applied = Unwrap(Field(test, "right"));
                if (!Is(Field(test, "operator"), ">"u8) || !SameLocal(left, count)) continue;
                bool exact = SameLocal(WithoutCast(applied), name);
                if (!exact && !tree.Text(applied).SequenceEqual(tree.Text(fixedMax))) continue;
                EmitDomain(sink, extent, test, left, applied, definition, formula, name, exact);
                break;
            }
        }
    }

    private IEnumerable<int> Disjuncts(int node, int depth = 0)
    {
        node = Unwrap(node);
        if (depth < 8 && Is(Field(node, "operator"), "||"u8))
        {
            foreach (int term in Disjuncts(Field(node, "left"), depth + 1)) yield return term;
            foreach (int term in Disjuncts(Field(node, "right"), depth + 1)) yield return term;
        }
        else if (node >= 0) yield return node;
    }

    private void EmitDomain(Call operation, int extent, int test, int quantity, int applied, int definition, int formula, int name, bool exact)
    {
        var limit = Observe(definition, "c-family-derived-domain-limit", "resource", "domain_limit_computation", ["CWE-1284"],
            ["native", "state-derived-domain-limit"], DomainEngine, [("limit", name), ("expression", formula)], locationNode: formula);
        var source = Observe(test, "c-family-domain-limited-input-quantity", "source", "input_quantity", DomainCwes,
            ["native", "domain-limited-quantity", exact ? "upper-bound:derived-limit" : "upper-bound:differs-from-derived-limit"],
            DomainEngine, [("quantity", quantity), ("applied_upper_bound", applied), ("derived_upper_bound", name)], [limit.Id], locationNode: quantity);
        var sink = Observe(operation.Node, "c-family-count-controlled-memory-operation", "sink", "count_controlled_memory_operation",
            ["CWE-805", "CWE-1284"], ["native", "count-controls-memory-extent"], DomainEngine,
            [("operation", operation.Node), ("quantity", quantity), ("extent", extent)], [limit.Id]);
        if (source.Availability.State == "excluded") return;
        var proof = exact ? Observe(test, "c-family-derived-domain-limit-validation", "validation", "domain_limit_validation", DomainCwes,
            ["native", "exact-derived-upper-bound-rejection"], DomainEngine, [("quantity", quantity), ("limit", applied)], [limit.Id]) : null;
        string state = proof == null ? "Unknown" : "Protected";
        PathStep[] steps = proof == null ? [Step("source", source), Step("sink", sink)] :
            [Step("source", source), Step("protection", proof), Step("sink", sink)];
        Paths.Add(new(FlowId(source, sink, state, steps), source.Id, sink.Id, sink.Capability, DomainCwes, state.ToLowerInvariant(),
            steps, proof == null ? ["applied_upper_bound_differs_from_derived_domain_limit", "runtime_quantity_may_exceed_domain_limit"] :
            ["derived_limit_expression_semantics_require_confirmation"], new("mehscan c-family domain-bound relationship 1", 1),
            proof == null ? null : [proof.Id]));
    }
}
