namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    internal const string SdkQueryResearchTag = "sdk-query:unresolved-operand-origin";
    private const string KnexEngine = "ast-grep 0.45.1 + bounded-knex-sdk";

    private void CollectKnex()
    {
        if (!moduleNames.Contains("knex")) return;
        var changes = new Lazy<ILookup<int, (int Node, string? Method)>>(SdkMemberWrites);
        foreach (int call in calls)
        {
            int callee = Callee(call);
            if (Kind(call) != "call_expression" || Text(Field(callee, "property")) != "raw") continue;
            int receiver = Field(callee, "object"), client = SdkValue(receiver);
            if (Kind(client) != "call_expression" || RuntimeModuleTarget(Callee(client)) is not ("knex" or "knex.knex" or "knex.default") ||
                !ValidSite(call) || Reach(call).State != "reachable" ||
                changes.Value[client].Any(write => write.Node < call && write.Method is (null or "raw"))) continue;

            var args = Children(Field(call, "arguments")).Take(2).ToArray();
            if (args.Length == 0 || Kind(args[0]) == "spread_element") continue;
            int query = RuntimeOperand(args[0]);
            if (query < 0) continue;
            Dictionary<string, int> operands = new() { ["query"] = query, ["database"] = receiver };
            List<string> tags = ["database", "sql", "knex", "query-role:sql-text"];
            if (args.Length == 2 && Kind(args[1]) != "spread_element")
            {
                operands["parameters"] = args[1];
                tags.Add("query-bindings:separate");
            }
            if (Literal(query).Value is not StringLiteral)
            {
                operands["dynamic_operand"] = query;
                tags.AddRange(["dynamic-query-operand", "review-origin:decision-critical", SdkQueryResearchTag]);
            }
            Procedural(call, "extended-sql-query", "sink", "database_query", operands, ["CWE-89"], [.. tags], "high",
                KnexEngine, new("knex.Knex.raw", Member(callee, unwrapTypeSyntax: true), "alias", "high"), "query");
        }
    }
}
