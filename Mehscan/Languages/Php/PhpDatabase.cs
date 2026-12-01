namespace Mehscan;

internal sealed partial class PhpDocument
{
    private const string LaravelDb = "illuminate\\support\\facades\\db";
    internal const string SqlTextResearch = "php-unlinked-query-text";
    internal const string FixedSqlProof = "php-fixed-sql-text-alternatives";

    private static bool QueryBuilder(string? type) => type is
        "doctrine\\dbal\\query\\querybuilder" or "doctrine\\orm\\querybuilder" or "illuminate\\database\\query\\builder" or EloquentBuilder;

    private void CollectDatabase(int call)
    {
        string kind = Kind(call);
        string method = FieldText(call, "name").ToLowerInvariant();
        if (kind is "member_call_expression" or "nullsafe_member_call_expression" &&
            method is not ("query" or "exec" or "prepare" or "execute" or "real_query" or "multi_query" or "execute_query" or
                "executequery" or "executestatement" or "fetchallassociative" or "fetchassociative" or "fetchone" or "createquery" or
                "where" or "andwhere" or "orwhere" or "having" or "andhaving" or "orhaving" or "orderby" or
                "addorderby" or "whereraw" or "orwhereraw" or "havingraw" or "orderbyraw" or "groupbyraw" or "selectraw" or "evaluate")) return;
        if (kind == "scoped_call_expression" && method is not ("select" or "selectone" or "insert" or "update" or "delete" or "statement" or
            "unprepared" or "raw" or "scalar" or "cursor" or "affectingstatement")) return;
        if (Arguments(call) is not { Length: > 0 } args) return;
        if (kind == "object_creation_expression")
        {
            if (Resolve(Children(call).FirstOrDefault(n => Kind(n) != "arguments", -1), false) == "mongodb\\driver\\query")
                Emit("php-extended-nosql-query", call, new() { ["nosql_query"] = args[0] }, "mongodb\\driver\\query");
            return;
        }
        if (kind == "scoped_call_expression")
        {
            if (Resolve(Field(call, "scope"), false) == LaravelDb)
                Query("php-extended-sql-facade", call, args[0], (args.Length > 1 ? args[1] : -1), LaravelDb + "::" + method);
            return;
        }
        int receiver = Field(call, "object");
        string? type = BoundType(receiver, call);
        if (type != null && project.IsClass(type)) return;
        string? symbol = type == null ? null : type + "::" + method;
        if (type == "pdo" && method is "query" or "exec" or "prepare")
            Query("php-pdo-query", call, args[0], -1, symbol, receiver);
        else if (type == "mysqli" && method is "query" or "real_query" or "multi_query" or "prepare" or "execute_query")
        {
            Query("php-mysqli-method-query", call, args[0], method == "execute_query" ? (args.Length > 1 ? args[1] : -1) : -1, symbol, receiver);
            if (method == "execute_query") Parameterization("php-mysqli-parameterization", call, args[0], (args.Length > 1 ? args[1] : -1), symbol);
        }
        else if (method == "execute" && StableValue(receiver) is >= 0 and var prepare && Kind(prepare) == "member_call_expression" &&
            FieldText(prepare, "name").Equals("prepare", StringComparison.OrdinalIgnoreCase) &&
            BoundType(Field(prepare, "object"), prepare) == "pdo" && Arguments(prepare) is { Length: > 0 } statement)
            Parameterization("php-pdo-statement-parameters", call, statement[0], args[0], "pdostatement::execute", prepare);
        else if (type is "mongodb\\driver\\manager" or "mongodb\\driver\\server" && method == "executequery" && args.Length >= 2)
            Emit("php-extended-nosql-execution", call, new() { ["database"] = receiver, ["nosql_query"] = args[1] }, symbol);
        else if (type == "domxpath" && method is "query" or "evaluate")
            Emit("php-extended-xpath-query", call, new() { ["boundary"] = receiver, ["expression"] = args[0] }, symbol);
        else if (QueryBuilder(type) && method is "whereraw" or "orwhereraw" or "havingraw" or "orderbyraw" or "groupbyraw" or "selectraw" ||
                 type?.StartsWith("doctrine\\", StringComparison.Ordinal) == true && (QueryBuilder(type) || type is
                 "doctrine\\dbal\\connection" or "doctrine\\orm\\entitymanagerinterface") &&
                 method is "executequery" or "executestatement" or "fetchallassociative" or "fetchassociative" or
                 "fetchone" or "createquery" or "where" or "andwhere" or "orwhere" or "having" or "andhaving" or
                 "orhaving" or "orderby" or "addorderby")
            Query("php-extended-sql-builder", call, args[0], -1, symbol, receiver);
    }

    private void Query(string rule, int call, int text, int parameters, string? symbol, int receiver = -1)
    {
        var operands = new Dictionary<string, int> { ["query"] = text };
        if (parameters >= 0) operands.Add("parameters", parameters);
        if (receiver >= 0) operands.Add("database", receiver);
        string? fixedText = FixedText(text);
        OperandFact[]? facts = fixedText != null || FixedTextAlternatives(text, 8)
            ? [new("query", "query_structure", Locate(text), Capture(text).Text, [FixedSqlProof])]
            : null;
        Emit(rule, call, operands, symbol, facts == null ? ["query-role:sql-text", SqlTextResearch] : ["query-role:sql-text"], facts,
            fixedRole: fixedText == null ? null : ("query", fixedText));
    }

    private void Parameterization(string rule, int call, int text, int values, string? symbol, int producer = -1)
    {
        if (values < 0 || Kind(values) == "null" || FixedText(text) == null) return;
        var operands = new Dictionary<string, int> { ["query"] = text, ["parameters"] = values };
        if (producer >= 0) operands.Add("statement_producer", producer);
        Emit(rule, call, operands, symbol);
    }

    private void Postgres(int call, string function, int[] args)
    {
        int offset = function is "pg_prepare" or "pg_send_prepare" ? 1 : 0;
        int required = function.EndsWith("_params", StringComparison.Ordinal) ? 2 + offset : 1 + offset;
        if (args.Length != required && args.Length != required + 1) return;
        int query = args.Length == required ? offset : offset + 1;
        Query("php-extended-pgsql-query", call, args[query], function.EndsWith("_params", StringComparison.Ordinal) ? args[query + 1] : -1,
            function, args.Length > required ? args[0] : -1);
    }
}
