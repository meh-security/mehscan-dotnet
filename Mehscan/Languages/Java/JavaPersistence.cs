namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string PersistenceEngine = "mehscan java-persistence-policy 1";
    private const string JdbcTemplate = "org.springframework.jdbc.core.JdbcTemplate";
    private const string JdbcOperations = "org.springframework.jdbc.core.JdbcOperations";
    private const string NamedJdbcTemplate = "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate";
    private const string NamedJdbcOperations = "org.springframework.jdbc.core.namedparam.NamedParameterJdbcOperations";

    private void AnnotateSql(int n, int query, Dictionary<string, int> operands, List<string> tags)
    {
        if (Operation(n) is "prepareStatement" or "prepareCall" or "createQuery" or "createNativeQuery")
        {
            tags.Add("query-construction:sql-builder");
            if (!PreparedConsumers(n).Any()) tags.Add("query-consumer:unresolved");
        }
        tags.Add("query-role:sql-text");
        var fact = Literal(query);
        if (fact.Value is StringLiteral) return;
        operands["dynamic_operand"] = query;
        tags.AddRange(["dynamic-query-operand", "review-origin:decision-critical", "query-operand:nonliteral", "dynamic-origin:unknown"]);
        tags.Add(OperandResearchTag);
    }

    private IEnumerable<int> PreparedConsumers(int n)
    {
        int declaring = tree[n].Parent;
        if (Kind(declaring) != "variable_declarator") yield break;
        int variable = Field(declaring, "name");
        if (variable < 0) yield break;
        foreach (int call in operations)
        {
            if (call <= n || Method(call) != Method(n) || !Valid(call)) continue;
            if (Lookup(Receiver(call)) is {} binding && binding.Name == variable && Stable(binding, call))
                yield return call;
        }
    }

    private static readonly string[] PreparedSetters = ["setString", "setInt", "setLong", "setObject", "setBoolean", "setDate",
        "setTimestamp", "setBytes", "setDouble", "setFloat", "setBigDecimal", "setNull", "setAsciiStream"];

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
        if (args.Length == 0) return;
        var operands = new Dictionary<string, int> { ["query"] = args[0] };
        if (args.Length >= 2 && api == "named-jdbc") operands["parameters"] = args[1];
        var tags = new List<string> { "database", "java", api };
        AnnotateSql(n, args[0], operands, tags);
        string canonical = types.First(type => Instance(Receiver(n), type));
        Add(n, "java-typed-persistence-query", "sink", "database_query", operands, ["CWE-89"], [.. tags], "high",
            PersistenceEngine, Symbol(n, canonical, declaration: true));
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
