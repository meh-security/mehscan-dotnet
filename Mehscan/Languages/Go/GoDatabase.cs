using System.Text.RegularExpressions;

namespace Mehscan;

internal sealed partial class GoDocument
{
    private void CollectDatabase(Call call)
    {
        string? receiver = Type(call.Receiver);
        string method = call.Method;
        bool context = method.EndsWith("Context", StringComparison.Ordinal);
        string operation = context ? method[..^7] : method;
        if (receiver == "gorm.io/gorm.DB")
        {
            CollectGorm(call);
            return;
        }
        if (Family(receiver, GoApi.Mongo) && receiver!.EndsWith(".Collection", StringComparison.Ordinal) &&
            method is "Find" or "FindOne" or "FindOneAndUpdate" or "FindOneAndDelete" or "UpdateOne" or "UpdateMany" or "DeleteOne" or "DeleteMany" && call.Arg(1) >= 0)
        {
            Synthetic(call.Node, "go-mongodb-query", "sensitive_operation", "database_query", Cwes("CWE-943"),
                ["database", "mongodb", "review-origin:decision-critical"], Operands(("filter", call.Arg(1)), ("dynamic_operand", call.Arg(1))));
            return;
        }
        if (receiver == "database/sql.Stmt" && operation is "Query" or "QueryRow" or "Exec")
        {
            CollectPrepared(call, context);
            return;
        }
        bool standard = receiver is "database/sql.DB" or "database/sql.Tx" or "database/sql.Conn";
        bool pgx = Family(receiver, GoApi.Pgx);
        bool sqlx = Family(receiver, "github.com/jmoiron/sqlx");
        if (!standard && !pgx && !sqlx) return;
        if (operation is not ("Query" or "QueryRow" or "Exec" or "Prepare" or "NamedExec" or "NamedQuery" or "Get" or "Select" or "Queryx" or "QueryRowx" or "Preparex" or "PrepareNamed")) return;
        if (!sqlx && operation is "NamedExec" or "NamedQuery" or "Get" or "Select" or "Queryx" or "QueryRowx" or "Preparex" or "PrepareNamed") return;
        int at = pgx && operation == "Prepare" ? 2 : pgx || context ? 1 : 0;
        if (operation is "Get" or "Select") ++at;
        int query = call.Arg(at);
        if (query < 0) return;
        string rule = pgx ? "go-extended-pgx-query" : sqlx && !standard ? "go-extended-sqlx-query" : "go-database-query";
        var operands = Operands(("query", query), ("context", context || pgx ? call.Arg(0) : -1),
            ("arguments", call.Arg(at + 1)), ("database", standard ? -1 : call.Receiver), ("destination", operation is "Get" or "Select" ? call.Arg(at - 1) : -1));
        for (int i = at + 2; i < call.Args.Length; i++) operands.Add("bound_argument_" + (i - at - 1), call.Args[i]);
        Catalog(call.Node, rule, operands);
        if (operation == "Prepare" && String(query) == null)
            Synthetic(call.Node, "go-dynamic-sql-prepare", "sink", "database_query", Cwes("CWE-89"),
                ["database", "sql", "prepare", "dynamic-query", "query-role:sql-text"], Operands(("query", query)), GrpcEngine, "high");
        if (call.Arg(at + 1) >= 0 && FixedQuery(query, 0))
            Catalog(call.Node, "go-sql-parameterization", Operands(("parameter", call.Arg(at + 1)), ("query", query)));
    }

    private void CollectPrepared(Call call, bool context)
    {
        var prepare = Site(OriginValue(call.Receiver));
        if (prepare.Method is not ("Prepare" or "PrepareContext") ||
            Type(prepare.Receiver) is not ("database/sql.DB" or "database/sql.Tx" or "database/sql.Conn")) return;
        int query = prepare.Arg(prepare.Method == "PrepareContext" ? 1 : 0);
        if (query < 0 || !FixedQuery(query, 0)) return;
        int first = context ? 1 : 0;
        var operands = Operands(("query", query), ("arguments", call.Arg(first)), ("context", context ? call.Arg(0) : -1));
        for (int i = first + 1; i < call.Args.Length; i++) operands.Add("bound_argument_" + (i - first), call.Args[i]);
        Catalog(call.Node, "go-database-query", operands);
        if (call.Arg(first) >= 0)
            Catalog(call.Node, "go-sql-parameterization", Operands(("parameter", call.Arg(first)), ("query", query)));
    }

    private static int IdParameter(string query)
    {
        if (query.AsSpan().ContainsAny('\'', '"', '`')) return -1;
        var match = SqlIdSlot().Match(query);
        if (!match.Success) return -1;
        var slot = match.Groups[1];
        if (slot.Value == "?") return query.AsSpan(0, slot.Index).Count('?');
        return int.TryParse(slot.ValueSpan[1..], out int position) ? position - 1 : -1;
    }

    [GeneratedRegex(@"\bwhere\s+(?:[a-z_]\w*\.)?(?:id|[a-z_]\w*_id)\s*=\s*(\?|\$[1-9]\d*)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex SqlIdSlot();

    private void CollectGorm(Call call)
    {
        if (call.Method is not ("Where" or "Or" or "Not" or "Raw" or "Exec" or "Order" or "Select" or "Group" or "Having" or "Joins" or "Table") || call.Arg(0) < 0) return;
        int query = call.Arg(0);
        bool structured = call.Method is "Where" or "Or" or "Not" && StructuredCondition(query);
        List<string> tags = ["database", "gorm", call.Method];
        if (structured) tags.AddRange(["query-role:structured-filter", "query-structure:gorm-condition-object"]);
        var operands = Operands(("query", query), ("structured_filter", structured ? query : -1), ("parameters", call.Arg(1)));
        for (int i = 2; i < call.Args.Length; i++) operands.Add("bound_argument_" + (i - 1), call.Args[i]);
        Synthetic(call.Node, "go-gorm-query", "sink", "database_query", Cwes("CWE-89"), [.. tags], operands);
        if (!structured && call.Method is "Where" or "Or" or "Not" or "Raw" or "Exec" or "Having" or "Joins" or "Select" &&
            call.Arg(1) >= 0 && FixedQuery(query, 0))
            Catalog(call.Node, "go-sql-parameterization", Operands(("parameter", call.Arg(1)), ("query", query)));
    }

    private bool StructuredCondition(int n)
    {
        string? type = Type(n);
        if (type == null) return false;
        if (type.StartsWith("map[", StringComparison.Ordinal) || type.StartsWith("struct{", StringComparison.Ordinal)) return true;
        return Subtree(0).Any(i => Kind(i) == "type_spec" && Name(i, "name") == type && Kind(Field(i, "type")) == "struct_type");
    }

    private bool FixedQuery(int n, int depth)
    {
        n = Unwrap(n);
        if (!Valid(n) || depth >= 8) return false;
        if (Kind(n) is "interpreted_string_literal" or "raw_string_literal") return true;
        if (Kind(n) == "identifier") return FixedQuery(Initializer(n, future: true), depth + 1);
        if (Kind(n) == "binary_expression" && Name(n, "operator") == "+")
            return FixedQuery(Field(n, "left"), depth + 1) && FixedQuery(Field(n, "right"), depth + 1);
        if (Kind(n) != "call_expression") return false;
        var call = Site(n);
        if (call.Canonical == "fmt.Sprintf")
            return call.Args.Length > 0 && call.Args.All(arg => Literal(arg).State == "known" || FixedQuery(arg, depth + 1));
        if (call.Receiver >= 0 || call.Args.Length != 0 || Lookup(call.Function) != null ||
            !Functions.TryGetValue(call.Method, out var candidates) || candidates is not [var target]) return false;
        var body = Field(target, "body");
        var returns = Subtree(body).Where(i => Kind(i) == "return_statement" && Function(i) == target).ToArray();
        return returns.Length > 0 && returns.All(r => Children(Children(r).FirstOrDefault(-1)).ToArray() is [var value] && FixedQuery(value, depth + 1));
    }

    private void FinalizeSql()
    {
        foreach (var key in observations.Keys.ToArray())
        {
            var observation = observations[key];
            var item = observation.Item;
            if (item is not { Kind: "sink", Capability: "database_query", CweCandidates: ["CWE-89"], Captures: {} captures } ||
                !observation.Operands.TryGetValue("query", out int query) || item.Tags.Contains("query-role:structured-filter")) continue;
            var queryCapture = captures["query"];
            List<OperandFact> facts = [.. item.Context.OperandFacts ?? []];
            List<string> tags = [.. item.Tags];
            if (!tags.Contains("query-role:sql-text")) tags.Add("query-role:sql-text");
            if (FixedQuery(query, 0))
                facts.Add(new("query", "query_structure", queryCapture.Location, queryCapture.Text, [FixedSqlProof]));
            else
            {
                if (!tags.Contains("review-origin:decision-critical")) tags.Add("review-origin:decision-critical");
                tags.Add(SqlResearchTag);
                if (!captures.ContainsKey("dynamic_operand")) captures["dynamic_operand"] = queryCapture;
                int producer = OriginValue(query);
                if (producer != Unwrap(query))
                {
                    facts.Add(new("query", "semantic_definition", Location(producer), "local_query_initializer", ["query_producer_and_per_site_execution"]));
                    facts.Add(new("query", "local_operand_origin", Location(producer), Text(producer),
                        ["initializer_and_callable_contract", "producer_or_caller_control", "exact_interpretation_and_effect"]));
                }
                int function = Function(observation.Node);
                if (function >= 0) facts.Add(new("resource_operation", "query_structure", Location(function), "local_callable_context", ["query_api_and_execution"]));
                int expression = producer >= 0 ? producer : query;
                if (Kind(expression) == "binary_expression" || Site(expression).Canonical == "fmt.Sprintf")
                {
                    tags.AddRange(["dynamic-query-composition", expression == query ? "query-composition:inline-expression" : "query-composition:bounded-local-alias", "dynamic-origin:local-expression"]);
                    captures["query_composition"] = Capture(expression);
                }
                else tags.AddRange(["dynamic-query-operand", "query-operand:nonliteral", "dynamic-origin:unknown"]);
            }
            observations[key] = observation with { Item = item with { Tags = [.. tags], Context = item.Context with { OperandFacts = [.. facts] } } };
        }
    }
}
