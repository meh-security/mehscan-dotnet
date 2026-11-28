namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string MongoFindRule = "extended-nosql-query";
    private const string MongoFindEngine = "ast-grep 0.45.1 + bounded-mongodb-sdk";
    private Dictionary<int, int[]>? mongoFilterOperands;

    private void CollectMongoFind()
    {
        if (!UsesMongoDriver) return;
        var writesByReceiver = new Lazy<ILookup<int, (int Node, string? Method)>>(SdkMemberWrites);
        var uses = new Lazy<ILookup<string, int>>(SdkOperandUses);
        foreach (int call in calls)
        {
            int callee = Callee(call);
            if (Kind(call) != "call_expression" || Text(Field(callee, "property")) != "find" ||
                !ValidSite(call) || Reach(call).State != "reachable" || observations.ContainsKey((Label + "-mongodb-where-query", call))) continue;
            int receiver = Field(callee, "object"), collection = SdkValue(receiver);
            if (!OwnedMethod(collection, "collection", call)) continue;
            int db = SdkValue(Field(Callee(collection), "object"));
            if (!OwnedMethod(db, "db", collection)) continue;
            int client = SdkValue(Field(Callee(db), "object"));
            if (Kind(client) != "new_expression" || !ValidSite(client) || RuntimeModuleTarget(Callee(client)) != "mongodb.MongoClient" ||
                Changed(client, "db", db) || Changed(db, "collection", collection) || Changed(collection, "find", call)) continue;

            int argument = Children(Field(call, "arguments")).FirstOrDefault(-1);
            int filter = RuntimeOperand(argument);
            if (filter < 0 || Kind(filter) == "spread_element") continue;
            int definition = SdkValue(filter);
            bool stable = filter == definition || ValidSite(definition) && SdkUnchangedOperand(filter, tree[call].Next, uses);
            int[]? fields = stable && Kind(definition) == "object" ? MongoStructuralInputs(definition).Distinct().Order().ToArray() : null;

            // When an alias escaped, retain the call and its operand for follow-up.
            // The earlier initializer cannot supply a path for that use.
            Dictionary<string, int> operands = new() { ["database"] = receiver, [stable ? "nosql_query" : "filter"] = filter };
            List<string> tags = ["database", "mongodb", "nosql", "query-filter"];
            if (fields is { Length: 0 })
                tags.Add("query-role:structured-filter");
            else
            {
                operands["dynamic_operand"] = filter;
                tags.AddRange(["dynamic-nosql-structure", "nosql-structure:unknown-document-structure", "review-origin:decision-critical", SdkQueryResearchTag]);
                if (fields != null) (mongoFilterOperands ??= [])[call] = fields;
            }
            Procedural(call, MongoFindRule, "sink", "database_query", operands, ["CWE-943"], [.. tags], "high", MongoFindEngine,
                new("mongodb.Collection.find", Member(callee, unwrapTypeSyntax: true), "alias", "high"), stable ? "nosql_query" : null);
        }

        bool OwnedMethod(int node, string method, int use) =>
            Kind(node) == "call_expression" && node > 0 && node != use && ValidSite(node) && Text(Field(Callee(node), "property")) == method;

        bool Changed(int receiver, string method, int use) =>
            writesByReceiver.Value[receiver].Any(write => write.Node < use && (write.Method == null || write.Method == method));
    }

    private IEnumerable<int> MongoStructuralInputs(int document, int depth = 0)
    {
        if (depth == 4) { yield return document; yield break; }
        var fields = new HashSet<string>(StringComparer.Ordinal);
        foreach (int property in Children(document).Reverse())
        {
            string kind = Kind(property);
            if (kind == "spread_element")
            {
                yield return Children(property).FirstOrDefault(property);
                continue;
            }
            int key = kind == "shorthand_property_identifier" ? property : Field(property, "key");
            int value = RuntimeOperand(key == property ? property : Field(property, "value"));
            if (Kind(key) == "computed_property_name")
            {
                yield return Children(key).FirstOrDefault(key);
                if (!MongoScalar(value)) yield return value >= 0 ? value : property;
                continue;
            }
            string? name = Kind(key) is "property_identifier" or "shorthand_property_identifier" ? Text(key) : QuotedRoute(key);
            if (name == null || name.Contains('\\') || name == "__proto__" || value < 0)
            {
                yield return value >= 0 ? value : property;
                continue;
            }
            if (!fields.Add(name)) continue;
            bool operatorKey = name.StartsWith('$');
            if (!operatorKey && Kind(value) == "object")
            {
                foreach (int operand in MongoStructuralInputs(value, depth + 1)) yield return operand;
            }
            else if (!operatorKey || name is "$eq" or "$ne" or "$gt" or "$gte" or "$lt" or "$lte")
            {
                if (!MongoScalar(value)) yield return value;
            }
            else if (Literal(value).State != "known") yield return value;
        }
    }

    private bool MongoScalar(int node)
    {
        node = SdkValue(node);
        return Kind(node) is "template_string" or "regex" ||
            Kind(node) == "call_expression" && BuiltinScalarConversion(node) != null ||
            Literal(node).Value is StringLiteral or NumberLiteral or BooleanLiteral or NullLiteral;
    }
}
