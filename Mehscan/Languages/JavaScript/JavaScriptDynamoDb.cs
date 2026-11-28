namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string DynamoClientPackage = "@aws-sdk/client-dynamodb";
    private const string DynamoDocumentPackage = "@aws-sdk/lib-dynamodb";
    private const string DynamoClient = DynamoClientPackage + ".DynamoDBClient";
    private const string DynamoDocumentClient = DynamoDocumentPackage + ".DynamoDBDocumentClient";
    private const string DynamoEngine = "ast-grep 0.45.1 + bounded-dynamodb-sdk";
    internal const string FixedDynamoExpressionTag = "dynamodb-query:fixed-expression";

    private void CollectDynamoDb()
    {
        if (!moduleNames.Contains(DynamoClientPackage) && !moduleNames.Contains(DynamoDocumentPackage)) return;
        var uses = new Lazy<ILookup<string, int>>(() => Subtree(0)
            .Where(n => Kind(n) is "identifier" or "shorthand_property_identifier").ToLookup(Text, StringComparer.Ordinal));
        var changes = new Lazy<ILookup<int, int>>(() => DynamoSendWrites().ToLookup(write => write.Receiver, write => write.Node));
        foreach (int call in calls)
        {
            int callee = Callee(call);
            if (Kind(call) != "call_expression" || Text(Field(callee, "property")) != "send") continue;
            int receiver = Field(callee, "object");
            if (DynamoClientType(receiver, 0) is not {} client || !ValidSite(call) || Reach(call).State != "reachable" ||
                changes.Value[DynamoValue(receiver)].Any(write => write < call)) continue;
            int argument = Children(Field(call, "arguments")).FirstOrDefault(-1);
            int command = DynamoValue(argument);
            if (Kind(command) != "new_expression" || DynamoCommandType(command) is not {} commandType || !ValidSite(command)) continue;
            int input = Children(Field(command, "arguments")).FirstOrDefault(-1);
            if (input < 0 || Kind(input) == "spread_element") continue;

            const string construction = "extended-nosql-command", dispatch = "extended-nosql-dispatch";
            var producer = (Label + "-" + construction, command);
            string[] tags = ["database", "dynamodb", "nosql", "query-filter"];
            if (!observations.ContainsKey(producer))
                Procedural(command, construction, "resource", "database_query", new() { ["command_input"] = input }, ["CWE-943"],
                    [.. tags, "query-construction:consumed"], "medium", DynamoEngine,
                    new(commandType, Member(Callee(command), unwrapTypeSyntax: true), "alias", "high"));

            int options = DynamoValue(input);
            int before = tree[call].Next;
            int[]? expressions = DynamoUnchanged(argument, before, uses) && DynamoUnchanged(input, before, uses) ?
                DynamoQueryExpressions(options, commandType) : null;
            Dictionary<string, int> operands = new() { ["database"] = receiver, ["query_container"] = argument };
            Dictionary<string, LiteralFact> literals = new();
            if (expressions == null)
                tags = [.. tags, "dynamodb-query:unresolved-input", "review:source-flow-required"];
            else
            {
                var values = expressions.Select(node => (Node: node, Fact: Literal(RuntimeOperand(node))))
                    .OrderBy(value => value.Fact.Value is StringLiteral).ToArray();
                for (int i = 0; i < values.Length; i++)
                {
                    string role = i == 0 ? "nosql_query" : "nosql_expression";
                    operands[role] = values[i].Node;
                    literals[role] = values[i].Fact;
                }
                if (values.All(value => value.Fact.Value is StringLiteral))
                    tags = [.. tags, FixedDynamoExpressionTag];
                else
                {
                    operands["dynamic_operand"] = values[0].Node;
                    tags = [.. tags, "dynamic-nosql-structure", "nosql-structure:expression-syntax", "review-origin:decision-critical"];
                }
            }
            Procedural(call, dispatch, "sink", "database_query", operands, ["CWE-943"], tags, "medium", DynamoEngine,
                new(client + ".send", Member(callee, unwrapTypeSyntax: true), "alias", "high"));
            var target = (Label + "-" + dispatch, call);
            var evidence = observations[target];
            observations[target] = evidence with { RelatedEvidence = [observations[producer].Id],
                Context = evidence.Context with { Literals = literals.Count == 0 ? null : literals } };
        }
    }

    private string? DynamoClientType(int node, int depth)
    {
        if (depth > 4) return null;
        node = DynamoValue(node);
        int callee = Callee(node);
        if (Kind(node) == "new_expression" && RuntimeModuleTarget(callee) == DynamoClient) return DynamoClient;
        if (Kind(node) != "call_expression" || RuntimeModuleTarget(callee) != DynamoDocumentClient + ".from") return null;
        int argument = Children(Field(node, "arguments")).FirstOrDefault(-1);
        return DynamoClientType(argument, depth + 1) == DynamoClient ? DynamoDocumentClient : null;
    }

    private string? DynamoCommandType(int command)
    {
        string? target = RuntimeModuleTarget(Callee(command));
        return target is DynamoClientPackage + ".QueryCommand" or DynamoClientPackage + ".ScanCommand" or DynamoClientPackage + ".ExecuteStatementCommand" or
            DynamoDocumentPackage + ".QueryCommand" or DynamoDocumentPackage + ".ScanCommand" or DynamoDocumentPackage + ".ExecuteStatementCommand"
            ? target : null;
    }

    private int DynamoValue(int node)
    {
        node = RuntimeOperand(node);
        for (int depth = 0; depth < 4 && Kind(node) == "identifier" && ValueBinding(node) is {} binding; depth++)
            node = RuntimeOperand(binding.Value);
        return node;
    }

    private IEnumerable<(int Receiver, int Node)> DynamoSendWrites()
    {
        foreach (int n in Subtree(0))
        {
            string kind = Kind(n);
            if (kind is not ("assignment_expression" or "augmented_assignment_expression" or "update_expression")) continue;
            int target = Field(n, kind == "update_expression" ? "argument" : "left");
            if (Kind(target) != "subscript_expression" && Text(Field(target, "property")) != "send") continue;
            yield return (DynamoValue(Field(target, "object")), n);
        }
    }

    private bool DynamoUnchanged(int node, int before, Lazy<ILookup<string, int>> uses)
    {
        node = RuntimeOperand(node);
        int owner = Scope(node);
        for (int depth = 0; Kind(node) == "identifier"; depth++)
        {
            if (depth == 4 || ValueBinding(node) is not {} binding || Scope(binding.Declaration) != owner) return false;
            string name = Text(node);
            // Earlier references can mutate or expose the object before this dispatch.
            if (uses.Value[name].Any(n => n > binding.Value && n != node && (n < before || Scope(n) != owner) &&
                Lookup(name, n) == binding)) return false;
            node = RuntimeOperand(binding.Value);
        }
        return true;
    }

    private int[]? DynamoQueryExpressions(int options, string command)
    {
        if (Kind(options) != "object") return null;
        var keys = new HashSet<string>(StringComparer.Ordinal);
        List<int> result = [];
        foreach (int property in Children(options))
        {
            int key = Kind(property) == "shorthand_property_identifier" ? property : Field(property, "key");
            string? name = Kind(key) is "property_identifier" or "shorthand_property_identifier" ? Text(key) : QuotedRoute(key);
            if (name == null || name.Contains('\\') || !keys.Add(name) || name is "QueryFilter" or "ScanFilter" or "__proto__") return null;
            bool expression = command.EndsWith(".ExecuteStatementCommand", StringComparison.Ordinal) ? name == "Statement" :
                name == "FilterExpression" || name == "KeyConditionExpression" && command.EndsWith(".QueryCommand", StringComparison.Ordinal);
            if (!expression) continue;
            int operand = key == property ? property : Field(property, "value");
            if (operand < 0) return null;
            result.Add(operand);
        }
        return [.. result];
    }
}
