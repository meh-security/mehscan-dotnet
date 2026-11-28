namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    internal const string ConditionalNoSqlResearchTag = "conditional-nosql-operand-research";

    private void CollectConditionalNoSqlReview(int operation, int predicate)
    {
        int owner = Scope(operation);
        var choices = UnresolvedChoices(LocalValue(predicate), 0).Distinct().Take(2).ToArray();
        if (choices.Length == 0 || !ValidSite(operation) || Reach(operation).State != "reachable") return;

        const string rule = "nosql-query-selector";
        int choice = choices[0];
        Procedural(operation, rule, "sensitive_operation", "database_query",
            new() { ["nosql_query"] = predicate, ["conditional_value"] = choice }, ["CWE-943"],
            ["nosql", "query-selector", "javascript-predicate", ConditionalNoSqlResearchTag], "medium", ObjectInputEngine);
        var site = (Label + "-" + rule, operation);
        var evidence = observations[site];
        string[] checks = ["conditional_value_branches", "receiving_api_interpretation"];
        List<OperandFact> facts = [];
        if (owner > 0) facts.Add(new("resource_operation", "query_structure", Location(owner), "local_callable_context", checks));
        if (choices.Length == 1) facts.Add(new("nosql_query", "semantic_definition", Location(choice), "conditional_query_value", checks));
        observations[site] = evidence with { Context = evidence.Context with { OperandFacts = [.. facts] } };

        int LocalValue(int node)
        {
            node = RuntimeOperand(node);
            for (int depth = 0; depth < 4 && Kind(node) == "identifier" &&
                ValueBinding(node) is {} binding && Scope(binding.Declaration) == owner; depth++)
                node = RuntimeOperand(binding.Value);
            return node;
        }

        IEnumerable<int> UnresolvedChoices(int node, int depth)
        {
            if (depth > 4) yield break;
            if (Kind(node) == "ternary_expression")
            {
                if (Literal(Field(node, "condition")).Value is not BooleanLiteral &&
                    (UsesRequest(Field(node, "consequence"), 0) || UsesRequest(Field(node, "alternative"), 0)))
                    yield return node;
                yield break;
            }
            if (Kind(node) == "binary_expression" && Text(Field(node, "operator")) == "+")
            {
                foreach (int choice in UnresolvedChoices(LocalValue(Field(node, "left")), depth + 1)) yield return choice;
                foreach (int choice in UnresolvedChoices(LocalValue(Field(node, "right")), depth + 1)) yield return choice;
            }
            else if (Kind(node) == "template_string")
                foreach (int slot in Children(node).Where(n => Kind(n) == "template_substitution").Take(8))
                    foreach (int choice in UnresolvedChoices(LocalValue(Children(slot).FirstOrDefault(-1)), depth + 1))
                        yield return choice;
        }

        bool UsesRequest(int node, int depth)
        {
            if (node < 0 || depth > 4) return false;
            node = LocalValue(node);
            if (RequestField(Member(node, unwrapTypeSyntax: true))) return true;
            if (Kind(node) != "call_expression" || BuiltinScalarConversion(node) is ("Number" or "parseInt" or "parseFloat"))
                return false;
            // Review the returned value separately. An argument alone does not establish what the call returns.
            return UsesRequest(Field(Callee(node), "object"), depth + 1) ||
                Children(Field(node, "arguments")).Take(4).Any(arg => UsesRequest(arg, depth + 1));
        }
    }
}
