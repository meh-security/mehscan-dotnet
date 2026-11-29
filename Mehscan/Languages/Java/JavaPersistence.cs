namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string PersistenceEngine = "mehscan java-persistence-policy 1";
    private const string JdbcTemplate = "org.springframework.jdbc.core.JdbcTemplate";
    private const string JdbcOperations = "org.springframework.jdbc.core.JdbcOperations";
    private const string NamedJdbcTemplate = "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate";
    private const string NamedJdbcOperations = "org.springframework.jdbc.core.namedparam.NamedParameterJdbcOperations";

    private OperandFact[]? AnnotateSql(int n, int query, Dictionary<string, int> operands, List<string> tags, bool singleSqlOperand = true)
    {
        if (Operation(n) is "prepareStatement" or "prepareCall" or "createQuery" or "createNativeQuery")
        {
            tags.Add("query-construction:sql-builder");
            bool jpa = Operation(n) is "createQuery" or "createNativeQuery";
            int execution = PreparedConsumers(n).FirstOrDefault(c => ConsumesPreparedQuery(c, jpa), -1);
            if (execution < 0) tags.Add("query-consumer:unresolved");
            else operands["query_execution"] = execution;
        }
        tags.Add("query-role:sql-text");
        bool knownLiteral = Literal(query).Value is StringLiteral;
        if (singleSqlOperand ? FixedSqlText(query) : knownLiteral)
        {
            if (knownLiteral) return null;
            var capture = Capture(query);
            return [new("query", "query_structure", capture.Location, capture.Text, [FixedSqlTextProof])];
        }
        operands["dynamic_operand"] = query;
        tags.AddRange(["dynamic-query-operand", "review-origin:decision-critical", "query-operand:nonliteral", "dynamic-origin:unknown"]);
        tags.Add(OperandResearchTag);
        int owner = Method(n);
        if (owner < 0) return null;
        List<OperandFact> context = [new("resource_operation", "query_structure", Location(owner), "local_callable_context", ["query_api_and_execution"])];
        int producer = ValueOrigin(query);
        if (producer != Unwrap(query) && Valid(producer) && Method(producer) == owner)
            context.Add(new("query", "semantic_definition", Location(producer), "local_query_initializer", ["query_producer_and_per_site_execution"]));
        return [.. context];
    }

    private bool ConsumesPreparedQuery(int call, bool jpa) => Kind(call) == "method_invocation" && Field(call, "arguments") >= 0 &&
        Args(call).Length == 0 && (jpa ? Operation(call) is "getResultList" or "getResultStream" or "getSingleResult" or "getSingleResultOrNull" or "executeUpdate" :
        Operation(call) is "execute" or "executeQuery" or "executeUpdate" or "executeLargeUpdate" or "executeBatch" or "executeLargeBatch");

    private IEnumerable<int> PreparedConsumers(int n)
    {
        int initializer = n;
        foreach (int call in ChainAfter(n))
        {
            if (!Valid(call) || Reach(call).State != "reachable") break;
            yield return call;
            if (!QueryFluentOption(Operation(call))) break;
            initializer = call;
        }
        if (Kind(tree[initializer].Parent) != "variable_declarator") yield break;
        foreach (int call in OperationsInMethod(Method(n)))
        {
            if (call <= initializer || !Valid(call)) continue;
            int receiver = ValueOrigin(Receiver(call));
            for (int depth = 0; depth < 5 && QueryFluentOption(Operation(receiver)); depth++)
                receiver = ValueOrigin(Receiver(receiver));
            if (receiver == n && Reach(call).State == "reachable") yield return call;
        }
    }

    private static bool QueryFluentOption(string method) => method is "setParameter" or "setMaxResults" or "setFirstResult" or
        "setHint" or "setFlushMode" or "setLockMode";

    private static readonly string[] PreparedSetters = ["setString", "setInt", "setLong", "setObject", "setBoolean", "setDate",
        "setTimestamp", "setBytes", "setDouble", "setFloat", "setBigDecimal", "setNull", "setAsciiStream"];

    private bool JdbcCallbackConnection(int receiver) => Lookup(Unwrap(receiver)) is { Type: < 0 } binding &&
        Kind(binding.Scope) == "lambda_expression" && StatementCreatorParameter(binding.Scope) == binding.Name &&
        JdbcCreatorCall(binding.Scope) is int call && call >= 0 && InstanceAny(Receiver(call), [JdbcTemplate, JdbcOperations]);

    private int StatementCreatorParameter(int lambda)
    {
        int parameters = Field(lambda, "parameters");
        return Kind(parameters) == "identifier" ? parameters :
            Kind(parameters) == "inferred_parameters" && Named(parameters).Take(2).ToArray() is [int single] ? single : -1;
    }

    private int JdbcCreatorCall(int lambda)
    {
        int arguments = tree[lambda].Parent;
        int call = tree[arguments].Parent;
        return Field(call, "arguments") == arguments && JdbcCreatorOverload(Operation(call), Args(call), lambda) ? call : -1;
    }

    private bool JdbcCreatorOverload(string method, int[] arguments, int first) =>
        Kind(first) == "lambda_expression" && arguments.Length > 0 && arguments[0] == first &&
        (method == "query" && arguments.Length == 2 || method == "update" && arguments.Length <= 2);

    private void CollectPersistence()
    {
        foreach (int n in operations)
        {
            if (Kind(n) != "method_invocation" || !Valid(n)) continue;
            string method = Operation(n);
            int receiver = Receiver(n);
            CollectRepositoryAccess(n, receiver, method);
            if (method is "createQuery" or "createNativeQuery" or "createNamedQuery" && InstanceAny(receiver, EntityManagers))
            {
                TypedQuery(n, "jpa", [.. EntityManagers]);
                continue;
            }
            if (method is "query" or "queryForObject" or "queryForList" or "queryForMap" or "update" or "execute" or "batchUpdate")
            {
                string? jdbc = Instance(receiver, NamedJdbcTemplate) ? NamedJdbcTemplate : Instance(receiver, NamedJdbcOperations) ? NamedJdbcOperations :
                    Instance(receiver, JdbcTemplate) ? JdbcTemplate : Instance(receiver, JdbcOperations) ? JdbcOperations : null;
                if (jdbc != null) TypedQuery(n, jdbc.Contains("namedparam", StringComparison.Ordinal) ? "named-jdbc" : "jdbc-template", [jdbc]);
                continue;
            }
            if (PreparedSetters.Contains(method) && Jdbc(receiver, "PreparedStatement"))
            {
                var args = Args(n);
                if (args.Length >= 2)
                    Add(n, "java-sql-parameterization", "sanitizer", "sql_parameterization", new() { ["parameter"] = args[0], ["value"] = args[1] },
                        ["CWE-89"], ["database", "sql", "parameterization", "jdbc"], "medium", AstGrepEngine);
            }
        }
    }

    private void TypedQuery(int n, string api, string[] types)
    {
        var args = Args(n);
        if (args.Length == 0 || api == "jdbc-template" && JdbcCreatorOverload(Operation(n), args, args[0])) return;
        var operands = new Dictionary<string, int> { ["query"] = args[0] };
        if (args.Length >= 2 && api == "named-jdbc") operands["parameters"] = args[1];
        var tags = new List<string> { "database", "java", api };
        // The positional JDBC batch overload can take a separate SQL statement in each argument slot.
        bool singleSqlOperand = api != "jdbc-template" || Operation(n) != "batchUpdate" || args.Length == 1;
        var operandFacts = AnnotateSql(n, args[0], operands, tags, singleSqlOperand);
        string canonical = types.First(type => Instance(Receiver(n), type));
        Add(n, "java-typed-persistence-query", "sink", "database_query", operands, ["CWE-89"], [.. tags], "high",
            PersistenceEngine, Symbol(n, canonical, declaration: true), operandFacts: operandFacts);
        if (api == "named-jdbc" && operands.ContainsKey("parameters"))
            Add(n, "java-named-jdbc-parameterization-control", "sanitizer", "sql_parameterization", operands,
                ["CWE-89"], ["database", "sql", "named-jdbc", "parameterization"], "high", PersistenceEngine);
        if (api == "jpa")
            foreach (int consumer in PreparedConsumers(n).Where(call => Operation(call) == "setParameter"))
            {
                var bound = Args(consumer);
                if (bound.Length >= 2)
                    Add(consumer, "java-jpa-query-parameterization-control", "sanitizer", "sql_parameterization",
                        new() { ["parameter"] = bound[0], ["value"] = bound[1] }, ["CWE-89"], ["database", "sql", "jpa", "parameterization"], "high", PersistenceEngine);
            }
    }
}
