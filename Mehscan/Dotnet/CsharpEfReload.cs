namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private readonly Dictionary<(int Statement, int Scope, string Receiver, string Method, string Selector), (int Index, int Key)> nextLookup = [];

    // The first bound lookup owns the review. An adjacent repeat retains its own location as related evidence.
    private bool RecordReload(int call, int key, int receiver, string method, string[] tags)
    {
        int statement = tree.Ancestors(call).FirstOrDefault(n => Kind(n) is "expression_statement" or "local_declaration_statement" or "return_statement", -1);
        if (statement < 0) return false;
        int scope = FlowScope(call);
        string target = Text(receiver), selector = Text(key);
        if (nextLookup.Remove((statement, scope, target, method, selector), out var origin) && ScalarKey(origin.Key, 3) && ScalarKey(key, 3))
        {
            var reload = AddObservation(call, key, EfLookup, "resource", "resource_access", "filter", ["CWE-639"],
                [.. tags, "resource-review:original-lookup"], EfEngine, "medium", includeLiteral: false, policy: UnknownPolicy);
            var original = Evidence[origin.Index];
            original.Captures!.Add("resource_reload", Capture(call));
            Evidence[origin.Index] = original with { RelatedEvidence = [reload.Id], Context = original.Context with
                { OperandFacts = [new("filter", "query_structure", reload.Location, "identity_preserving_adjacent_reload", ["original_resource_authority", "operation_effects"])] } };
            return true;
        }
        int binding = tree[call].Parent;
        while (Kind(binding) is "await_expression" or "parenthesized_expression" or "equals_value_clause") binding = tree[binding].Parent;
        if (Kind(binding) is not ("variable_declarator" or "assignment_expression" or "property_declaration")) return false;
        int variable = tree.Field(binding, Kind(binding) == "assignment_expression" ? "left" : "name");
        if (Kind(variable) != "identifier") return false;
        for (int next = tree[statement].Next; next < tree[tree[statement].Parent].Next; next = tree[next].Next)
        {
            if (!tree[next].Named || Kind(next) == "comment") continue;
            nextLookup.TryAdd((next, scope, target, method, selector), (Evidence.Count, key));
            break;
        }
        return false;
    }

    private bool ScalarKey(int node, int depth)
    {
        if (depth == 0 || node < 0) return false;
        while (Kind(node) is "await_expression" or "parenthesized_expression") node = Named(node).FirstOrDefault(-1);
        if (Kind(node) is "string_literal" or "raw_string_literal" or "interpolated_string_expression" or "integer_literal" or "real_literal" or "boolean_literal" or "null_literal") return true;
        if (Kind(node) == "invocation_expression")
        {
            int fn = tree.Field(node, "function");
            return Name(fn) == "ToString" && ScalarKey(tree.Field(fn, "expression"), depth - 1);
        }
        if (Kind(node) != "identifier") return false;
        string name = Text(node);
        int scope = FlowScope(node), binding = -1;
        for (int n = scope + 1; n < node; n++)
        {
            bool parameter = Kind(n) == "parameter";
            if (!parameter && Kind(n) is not ("variable_declarator" or "assignment_expression" or "property_declaration")) continue;
            if (FlowScope(n) != scope || Text(tree.Field(n, Kind(n) == "assignment_expression" ? "left" : "name")) != name) continue;
            if (!parameter)
            {
                int block = tree.Ancestors(n).FirstOrDefault(i => Kind(i) is "block" or "for_statement" or "foreach_statement" or "using_statement" or "fixed_statement" or "switch_section", -1);
                if (block < 0 || node >= tree[block].Next) continue;
            }
            if (binding >= 0) return false;
            binding = n;
        }
        if (binding < 0) return false;
        int type = tree.Field(binding, "type");
        string spelling = Text(type >= 0 ? type : tree.Field(tree[binding].Parent, "type"));
        if (spelling is "string" or "int" or "long" or "short" or "byte" or "sbyte" or "uint" or "ulong" or "ushort" or "double" or "float" or "decimal" or "bool" or "char") return true;
        string head = spelling.Split('.', 2)[0];
        if (!declaredTypes.Contains(head) && !ReceiverDeclarations(head).Any(n => n < node && FlowScope(n) == scope))
        {
            foreach (string canonical in ScalarTypes)
                if (spelling == canonical || spelling == Terminal(canonical) && Imports("System") ||
                    usings.Contains("using" + spelling + "=" + canonical + ";") || usings.Contains("globalusing" + spelling + "=" + canonical + ";")) return true;
        }
        int value = tree.Field(binding, Kind(binding) == "assignment_expression" ? "right" : "value");
        if (value < 0) return false;
        for (int n = tree[binding].Next; n <= node; n++)
        {
            if (Kind(n) == "argument" && tree.Children(n).Any(c => Text(c) is "ref" or "out") && Named(n).Any(c => Text(c) == name)) return false;
            if (Kind(n) == "assignment_expression" && Text(tree.Field(n, "left")) == name || Kind(n) == "variable_declarator" && Name(n) == name) return false;
        }
        return ScalarKey(value, depth - 1);
    }
    private static readonly string[] ScalarTypes = ["System.String", "System.Guid", "System.DateTime", "System.DateOnly", "System.TimeOnly", "System.TimeSpan", "System.DateTimeOffset"];
}
