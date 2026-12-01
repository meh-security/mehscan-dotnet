namespace Mehscan;

internal sealed partial class PythonDocument
{
    internal const string FixedSqlProof = "fixed_python_sql_text";
    internal const string SqlExpressionResearch = "python-query:unbound-expression-consumer";
    private const string SqlExpression = "python-extended-sql-expression";
    private const string DatabaseQuery = "python-database-query";
    private const string ProcedureCall = "python-stored-procedure-call";
    private const string ExtendedQuery = "python-extended-sql-query";
    private const string Parameterization = "python-sql-parameterization";

    internal static bool SupportsSql(string id) => id is SqlExpression or DatabaseQuery or ProcedureCall or ExtendedQuery or Parameterization;

    private enum DatabaseType
    {
        None, DbConnection, DbCursor, DbPool, DjangoConnection, DjangoCursor, SqliteConnection, SqliteCursor, Psycopg2Connection, Psycopg2Cursor,
        AsyncPgPool, AsyncPg, AlchemySession, AlchemyConnection, AlchemyEngine, AlchemyFactory
    }
    private sealed record SqlCall(int Call, int Query, int Parameters, string Rule, bool Consumer);
    private readonly Dictionary<(int Node, int Depth), DatabaseType> databaseTypes = [];

    private void AddSql(IReadOnlyDictionary<string, RuleDefinition> definitions, PythonProject project,
        List<PythonEvidence> evidence, Dictionary<int, PythonEvidence> ingress, List<DirectPath> paths)
    {
        var localModules = project.LocalModules;
        BindConnectionCallbacks(localModules);
        BindMethodCalls();
        Dictionary<int, SqlCall> expressions = [];
        Dictionary<int, SqlCall> consumers = [];
        Dictionary<int, Location[]>? expressionReceivers = null;
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            var canonical = Resolve(function, localModules)?.Canonical;
            if (IsSqlExpression(canonical))
            {
                var args = new PythonArguments(this, Field(call, "arguments"));
                bool sqlalchemy = canonical!.StartsWith("sqlalchemy.", StringComparison.Ordinal);
                int query = args.Operand(0, sqlalchemy ? "text" : "sql");
                if (query < 0 || !Valid(call)) continue;
                expressions.Add(call, new(call, query, sqlalchemy ? -1 : args.Operand(1, "params"), SqlExpression, !sqlalchemy));
                continue;
            }
            if (Kind(function) != "attribute" || MemberWritten(function)) continue;
            string method = Name(function, "attribute");
            if (method is not ("execute" or "executemany" or "executescript" or "exec_driver_sql" or "callproc" or
                "fetch" or "fetchrow" or "fetchval" or "prepare" or "mogrify")) continue;
            int receiver = Field(function, "object");
            var type = DatabaseReceiver(receiver, localModules, 12);
            string? rule = SqlOperation(method, type);
            if (rule == null || !Valid(call)) continue;
            var operands = new PythonArguments(this, Field(call, "arguments"));
            string? queryName = rule == ProcedureCall ? "name" : type is DatabaseType.AlchemySession or DatabaseType.AlchemyConnection ? "statement" :
                type == DatabaseType.AsyncPg ? "query" : type == DatabaseType.DjangoCursor ? "sql" : null;
            int argument = operands.Operand(0, queryName);
            if (argument < 0) continue;
            int parameters = method is ("executescript" or "prepare" or "callproc" or "mogrify") ? -1 :
                operands.Operand(1, method == "exec_driver_sql" ? "parameters" :
                    type is DatabaseType.AlchemySession or DatabaseType.AlchemyConnection or DatabaseType.DjangoCursor ? "params" : "parameters");
            consumers.Add(call, new(call, argument, parameters, rule, true));
        }

        foreach (var consumer in consumers.Values)
        {
            int root = UnwrapSql(consumer.Query);
            if (Kind(root) == "identifier" && Initializer(root) is >= 0 and var assigned) root = UnwrapSql(assigned);
            if (expressions.TryGetValue(root, out var expression))
            {
                expressions[root] = expression with { Consumer = true };
                int receiver = Field(Field(consumer.Call, "function"), "object");
                if (SessionProvider(receiver) is {} session)
                    (expressionReceivers ??= [])[expression.Call] = session.Sites;
                if (mutations != null && IsAlchemyText(Resolve(Field(expression.Call, "function"), localModules)?.Canonical))
                    AddSqlMutation(consumer.Call, expression.Query, localModules, boundText: true);
                AddParameterEvidence(consumer, expression.Query);
                continue;
            }
            // ORM Session.execute accepts SQL expression objects. Require textual SQL
            // before admitting a dynamic statement from a typed SQLAlchemy receiver.
            int function = Field(consumer.Call, "function");
            AddSqlMutation(consumer.Call, root, localModules, boundText: false);
            if (Name(function, "attribute") == "execute")
            {
                var type = DatabaseReceiver(Field(function, "object"), localModules, 12);
                if (type is DatabaseType.AlchemySession or DatabaseType.AlchemyConnection && !StringExpression(root)) continue;
            }
            AddQuery(consumer);
            AddParameterEvidence(consumer, consumer.Query);
        }
        foreach (var expression in expressions.Values)
        {
            AddQuery(expression);
            AddParameterEvidence(expression, expression.Query);
        }

        void AddQuery(SqlCall sql)
        {
            var at = Locate(sql.Call);
            var rule = definitions[sql.Rule];
            Dictionary<string, int> operands = new(StringComparer.Ordinal) { ["query"] = sql.Query };
            if (sql.Parameters >= 0) operands["parameters"] = sql.Parameters;
            int budget = 48;
            bool fixedText = FixedSqlText(sql.Query, ref budget);
            var match = Capture(sql.Query);
            OperandFact[]? facts = fixedText ? [new("query", "query_structure", match.Location, match.Text, [FixedSqlProof])] : null;
            var provider = sql.Rule == SqlExpression ? expressionReceivers?.GetValueOrDefault(sql.Call) :
                SessionProvider(Field(Field(sql.Call, "function"), "object"))?.Sites;
            if (provider != null)
                facts = [.. facts ?? [], .. provider.Select(site => new OperandFact("database_receiver", "semantic_definition",
                    site, "bound SQLAlchemy session provider", ["runtime_driver"]))];
            if (sql.Rule != SqlExpression && (callbackOrigins.Count != 0 || methodInputs.Count != 0))
            {
                int receiver = ReceiverOrigin(Field(Field(sql.Call, "function"), "object"), 6);
                if (ParameterSupplier(receiver, 1) is >= 0 and var handler && callbackOrigins.TryGetValue(handler, out var registrations))
                    facts = [.. facts ?? [], .. registrations.Select(site => ReceiverFact(site, "SQLAlchemy connection callback"))];
                else if (MethodDeliveries(receiver) is { Count: > 0 } callers && !parameterTypes.ContainsKey((scopes[receiver], Text(receiver))))
                    facts = [.. facts ?? [], .. callers.Select(site => ReceiverFact(site.Call, "connection argument supplied by an owned method call"))];
            }
            string[] tags = [.. rule.Tags, "query-role:sql-text"];
            if (!sql.Consumer && !fixedText) tags = [.. tags, SqlExpressionResearch];
            if (!fixedText && SqlEnvironmentFacts(sql.Query, project) is { Length: > 0 } configuration)
            {
                if (!tags.Contains(SqlExpressionResearch)) tags = [.. tags, SqlExpressionResearch];
                facts = [.. facts ?? [], .. configuration];
            }
            var item = Observe(rule, sql.Call, at, operands, tags, facts, null);
            evidence.Add(item);
            if (!fixedText)
            {
                AddForwardedSink(sql.Call, item, operands, followComposition: true);
                if (ingress.Count != 0) LinkDirectInputs(item, operands, ingress, paths, composition: true);
            }
        }

        OperandFact ReceiverFact(int site, string purpose) =>
            new("database_receiver", "semantic_definition", Locate(site), purpose, ["runtime_driver"]);

        void AddParameterEvidence(SqlCall sql, int query)
        {
            if (sql.Parameters < 0 || Kind(UnwrapSql(sql.Parameters)) == "none" || sql.Rule == ProcedureCall) return;
            var at = Locate(sql.Call);
            var definition = definitions[Parameterization];
            evidence.Add(Observe(definition, sql.Call, at, new() { ["query"] = query, ["parameters"] = sql.Parameters },
                definition.Tags, null, null));
        }
    }

    private static bool IsAlchemyText(string? canonical) => canonical is "sqlalchemy.text" or "sqlalchemy.sql.text" or "sqlalchemy.sql.expression.text";

    private static bool IsSqlExpression(string? canonical) => IsAlchemyText(canonical) || canonical is
        "django.db.models.RawSQL" or "django.db.models.expressions.RawSQL";

    private static string? SqlOperation(string method, DatabaseType type) => method switch
    {
        "execute" when type is DatabaseType.DbCursor or DatabaseType.DbConnection or DatabaseType.DjangoCursor or DatabaseType.SqliteConnection or DatabaseType.SqliteCursor or
            DatabaseType.Psycopg2Cursor or DatabaseType.AlchemyConnection or DatabaseType.AlchemySession or DatabaseType.AsyncPg => DatabaseQuery,
        "executemany" when type is DatabaseType.DbCursor or DatabaseType.DjangoCursor or DatabaseType.SqliteConnection or DatabaseType.SqliteCursor or
            DatabaseType.Psycopg2Cursor or DatabaseType.AsyncPg => DatabaseQuery,
        "executescript" when type is DatabaseType.SqliteCursor or DatabaseType.SqliteConnection => DatabaseQuery,
        "callproc" when type is DatabaseType.DbCursor or DatabaseType.DjangoCursor or DatabaseType.Psycopg2Cursor => ProcedureCall,
        "fetch" or "fetchrow" or "fetchval" or "prepare" when type == DatabaseType.AsyncPg => ExtendedQuery,
        "mogrify" when type == DatabaseType.Psycopg2Cursor => ExtendedQuery,
        "exec_driver_sql" when type == DatabaseType.AlchemyConnection => ExtendedQuery,
        _ => null
    };

    private DatabaseType DatabaseReceiver(int node, IReadOnlySet<string> localModules, int depth)
    {
        if (node < 0 || depth <= 0) return DatabaseType.None;
        node = UnwrapSql(node);
        var key = (node, depth);
        if (databaseTypes.TryGetValue(key, out var known)) return known;
        return databaseTypes[key] = InferDatabaseReceiver(node, localModules, depth);
    }

    private DatabaseType InferDatabaseReceiver(int node, IReadOnlySet<string> localModules, int depth)
    {
        if (Kind(node) == "identifier")
        {
            if (Resolve(node, localModules)?.Canonical == "django.db.connection") return DatabaseType.DjangoConnection;
            if (parameterTypes.TryGetValue((scopes[node], Text(node)), out int annotation))
                return TypedDatabase(Resolve(annotation, localModules)?.Canonical);
            if (CallbackParameter(node)) return DatabaseType.DbConnection;
            if (MethodInputType(node, localModules, depth - 1) is not DatabaseType.None and var forwarded) return forwarded;
            return DatabaseReceiver(Initializer(node), localModules, depth - 1);
        }
        if (Kind(node) == "attribute")
        {
            if (Name(node, "attribute") == "connection" && Resolve(node, localModules)?.Canonical == "django.db.connection") return DatabaseType.DjangoConnection;
            if (Name(node, "attribute") == "session" && bindingProject is {} project && !MemberWritten(node) &&
                FlaskAlchemyExtension(Field(node, "object"), project, 8)) return DatabaseType.AlchemySession;
            return InstanceFieldType(node, localModules, depth - 1);
        }
        if (Kind(node) == "subscript" && Resolve(StableValue(Field(node, "value")), localModules)?.Canonical == "django.db.connections")
            return DatabaseType.DjangoConnection;
        if (Kind(node) != "call") return DatabaseType.None;
        int function = Field(node, "function");
        var canonical = Resolve(function, localModules)?.Canonical;
        var constructor = canonical switch
        {
            "sqlite3.connect" or "sqlcipher3.connect" or "aiosqlite.connect" => DatabaseType.SqliteConnection,
            "psycopg2.connect" => DatabaseType.Psycopg2Connection,
            "psycopg.connect" or "oracledb.connect" or "pymysql.connect" or "mysql.connector.connect" => DatabaseType.DbConnection,
            "asyncpg.connect" or "asyncpg.connection.connect" => DatabaseType.AsyncPg,
            "asyncpg.create_pool" or "asyncpg.pool.create_pool" => DatabaseType.AsyncPgPool,
            "oracledb.create_pool" or "psycopg_pool.ConnectionPool" or "psycopg_pool.AsyncConnectionPool" => DatabaseType.DbPool,
            "sqlalchemy.create_engine" or "sqlalchemy.ext.asyncio.create_async_engine" => DatabaseType.AlchemyEngine,
            "sqlalchemy.orm.sessionmaker" or "sqlalchemy.ext.asyncio.async_sessionmaker" => DatabaseType.AlchemyFactory,
            _ => TypedDatabase(canonical)
        };
        if (constructor != DatabaseType.None) return constructor;
        if (SessionProvider(node) != null) return DatabaseType.AlchemySession;
        if (Kind(function) == "identifier" && DatabaseReceiver(Initializer(function), localModules, depth - 1) == DatabaseType.AlchemyFactory)
            return DatabaseType.AlchemySession;
        if (Kind(function) != "attribute") return DatabaseType.None;
        string method = Name(function, "attribute");
        int receiver = Field(function, "object");
        if (method is "cursor" or "connect" or "begin" or "acquire" or "connection" or "getconn")
        {
            var owner = DatabaseReceiver(receiver, localModules, depth - 1);
            var child = (method, owner) switch
            {
                ("cursor", DatabaseType.DbConnection) => DatabaseType.DbCursor,
                ("cursor", DatabaseType.DjangoConnection) => DatabaseType.DjangoCursor,
                ("cursor", DatabaseType.SqliteConnection) => DatabaseType.SqliteCursor,
                ("cursor", DatabaseType.Psycopg2Connection) => DatabaseType.Psycopg2Cursor,
                ("connect" or "begin", DatabaseType.AlchemyEngine) => DatabaseType.AlchemyConnection,
                ("acquire" or "connection" or "getconn", DatabaseType.DbPool) => DatabaseType.DbConnection,
                ("acquire", DatabaseType.AsyncPgPool) => DatabaseType.AsyncPg,
                _ => DatabaseType.None
            };
            if (child != DatabaseType.None) return child;
        }
        return InstanceMethodType(function, localModules, depth - 1);
    }

    private static DatabaseType TypedDatabase(string? canonical) => canonical switch
    {
        "sqlite3.Connection" or "aiosqlite.Connection" => DatabaseType.SqliteConnection,
        "sqlite3.Cursor" or "aiosqlite.Cursor" => DatabaseType.SqliteCursor,
        "psycopg2.extensions.connection" => DatabaseType.Psycopg2Connection,
        "psycopg2.extensions.cursor" => DatabaseType.Psycopg2Cursor,
        "psycopg.Connection" or "psycopg.AsyncConnection" or "oracledb.Connection" => DatabaseType.DbConnection,
        "psycopg.Cursor" or "psycopg.AsyncCursor" or "oracledb.Cursor" => DatabaseType.DbCursor,
        "asyncpg.Connection" or "asyncpg.connection.Connection" => DatabaseType.AsyncPg,
        "sqlalchemy.orm.Session" or "sqlalchemy.orm.session.Session" or "sqlalchemy.ext.asyncio.AsyncSession" or
            "sqlalchemy.ext.asyncio.session.AsyncSession" => DatabaseType.AlchemySession,
        "sqlalchemy.Connection" or "sqlalchemy.engine.Connection" or "sqlalchemy.ext.asyncio.AsyncConnection" => DatabaseType.AlchemyConnection,
        "sqlalchemy.Engine" or "sqlalchemy.engine.Engine" or "sqlalchemy.ext.asyncio.AsyncEngine" => DatabaseType.AlchemyEngine,
        _ => DatabaseType.None
    };

    private int UnwrapSql(int node)
    {
        while (Kind(node) is "parenthesized_expression" or "await") node = Children(node).FirstOrDefault(-1);
        return node;
    }

    private bool StringExpression(int node) => Kind(node) is "string" or "concatenated_string" ||
        Kind(node) == "binary_operator" && Children(node).Any(child => Kind(child) is "string" or "concatenated_string");

    private bool FixedSqlText(int node, ref int budget)
    {
        node = UnwrapSql(node);
        if (--budget < 0) return false;
        switch (Kind(node))
        {
            case "identifier":
                int initializer = Initializer(node);
                return initializer >= 0 && FixedSqlText(initializer, ref budget);
            case "string":
                foreach (int child in Children(node))
                {
                    if (Kind(child) == "interpolation" && (Children(child).ToArray() is not [var value] || !FixedSqlText(value, ref budget))) return false;
                    if (Kind(child) != "string_start") continue;
                    foreach (char ch in Text(child))
                    {
                        if (ch is '\'' or '"') break;
                        if (ch is 'b' or 'B' or 't' or 'T') return false;
                    }
                }
                return true;
            case "concatenated_string":
                foreach (int child in Children(node))
                    if (!FixedSqlText(child, ref budget)) return false;
                return true;
            case "binary_operator" when Name(node, "operator") == "+":
                return FixedSqlText(Field(node, "left"), ref budget) && FixedSqlText(Field(node, "right"), ref budget);
            case "conditional_expression":
                return Children(node).ToArray() is [var consequence, _, var alternative] &&
                    FixedSqlText(consequence, ref budget) && FixedSqlText(alternative, ref budget);
            default:
                return false;
        }
    }
}
