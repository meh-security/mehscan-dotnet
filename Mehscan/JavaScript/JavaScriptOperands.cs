namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private int LexicalOwner(int n) => tree.Ancestors(n).FirstOrDefault(i => Kind(i) is "statement_block" or "program");
    private OperandFact Boundary(string role, int n, string reason) => new(role, "operand_boundary", Location(n), reason, [reason]);

    private int LocalOperand(int n, string role, List<OperandFact> facts)
    {
        string name = Text(n);
        int owner = LexicalOwner(n);
        var candidates = bindings.GetValueOrDefault(name)?.Where(b => Kind(b.Declaration) == "variable_declarator" && LexicalOwner(b.Declaration) == owner).ToArray();
        if (candidates is not [var binding])
        {
            facts.Add(Boundary(role, n, "unique_local_const_binding"));
            return -1;
        }
        int d = binding.Declaration, value = binding.Value;
        if (value < 0) { facts.Add(Boundary(role, d, "operand_initializer")); return -1; }
        facts.Add(new(role, "local_operand_origin", Location(value), name, ["local_binding_applicability"]));
        if (!tree.Text(tree[d].Parent).StartsWith("const "u8) || tree[tree[d].Parent].Next > n)
        {
            facts.Add(Boundary(role, d, "direct_local_const_binding"));
            return -1;
        }
        if (Scope(n) != Scope(d)) { facts.Add(Boundary(role, n, "callable_owner")); return -1; }
        return value;
    }

    private SortedDictionary<string, int>? SelectorProperties(int n)
    {
        if (Kind(n) != "object") return null;
        var fields = new SortedDictionary<string, int>(StringComparer.Ordinal);
        foreach (int property in Children(n))
        {
            int key = Field(property, "key"), value = Field(property, "value");
            if (Kind(property) == "shorthand_property_identifier") key = value = property;
            else if (Kind(property) != "pair" || Kind(key) is not ("property_identifier" or "string")) return null;
            if (!fields.TryAdd(QuotedRoute(key) ?? Text(key), value)) return null;
        }
        return fields;
    }

    private List<OperandFact> SelectorFacts(int call, Dictionary<string, int> operands)
    {
        List<OperandFact> facts = [];
        if (!operands.TryGetValue("filter", out int filter)) return facts;
        var args = Children(Field(call, "arguments")).ToArray();
        if (args.Length != 1 || SelectorProperties(args[0])?.GetValueOrDefault("where", -1) != filter)
        {
            facts.Add(Boundary("filter", filter, "effective_selector_slot"));
            return facts;
        }
        bool dynamic = calls.Any(c => Member(Callee(c)) == "eval");
        int obj = filter;
        if (Kind(filter) == "identifier")
        {
            if (dynamic) { facts.Add(Boundary("filter", filter, "dynamic_scope_observer")); return facts; }
            obj = LocalOperand(filter, "filter", facts);
            if (obj < 0) return facts;
        }
        var fields = SelectorProperties(obj);
        if (fields == null) { facts.Add(Boundary("filter", obj, "selector_members_or_overrides")); return facts; }
        if (fields.Count is 0 or > 8) return facts;
        bool fixedValues = true;
        foreach (var (key, expression) in fields)
        {
            string role = "resource_selector." + key;
            int origin = expression;
            if (Kind(origin) is "identifier" or "shorthand_property_identifier")
            {
                if (dynamic) { facts.Add(Boundary(role, origin, "dynamic_scope_observer")); fixedValues = false; continue; }
                origin = LocalOperand(origin, role, facts);
                if (origin < 0) { fixedValues = false; continue; }
            }
            string shape = Kind(origin) switch
            {
                "string" or "number" or "true" or "false" or "null" => "fixed_scalar", "member_expression" or "subscript_expression" => "member_read",
                "call_expression" or "await_expression" => "call", _ => "unresolved_expression"
            };
            fixedValues &= shape == "fixed_scalar";
            facts.Add(new(role, "query_structure", Location(origin), "selector_origin:" + shape, ["identity_producer", "resource_identity_matches_subject", "operation_authorization"]));
        }
        if (fixedValues) facts.Add(new("filter", "query_structure", Location(obj), "resource_selector:fixed_equality", ["operation_authorization", "result_disclosure_policy"]));
        return facts;
    }
}
