using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string CommandText = "csharp-sql-command-text", DapperQuery = "csharp-dapper-database-query",
        DatabaseQuery = "csharp-database-query", SqlBinding = "csharp-sql-parameterization", StoredProcedure = "query-role:stored-procedure-name";
    public static readonly string[] DatabaseRuleIds = [CommandText, DapperQuery, DatabaseQuery, SqlBinding];
    private static readonly Lazy<PatternSet<RulePattern>> DatabasePatterns = new(() => RuleCatalog.Compile([Language.Csharp],
        name => name.Replace('\\', '/').StartsWith("rules/cwe-89/", StringComparison.Ordinal), id => id is DatabaseQuery or SqlBinding)[Language.Csharp]);
    private readonly Dictionary<int, bool> storedInitializers = [];

    private bool IsStoredInitializer(int node)
    {
        if (storedInitializers.TryGetValue(node, out bool stored)) return stored;
        for (int n = node + 1; n < tree[node].Next; n++)
            if (Kind(n) == "assignment_expression" && Text(tree.Field(n, "left")).Trim() == "CommandType" && StoredValue(n))
                return storedInitializers[node] = true;
        return storedInitializers[node] = false;
    }
    private bool StoredValue(int assignment) => Compact(Text(tree.Field(assignment, "right"))).EndsWith("CommandType.StoredProcedure", StringComparison.Ordinal);

    public void CollectDatabase()
    {
        if (tree.Source.IndexOf("Command"u8) >= 0 || tree.Source.IndexOf("Sql"u8) >= 0 || tree.Source.IndexOf("AddWithValue"u8) >= 0 || tree.Source.IndexOf("DataAdapter"u8) >= 0)
        {
            foreach (var hit in Scanner.Matches(tree, source, DatabasePatterns.Value, true, null))
            {
                var rule = hit.Rule.Definition;
                if (rule.Id == DatabaseQuery && hit.Matcher.CaptureFirstNode(hit.Rule.Captures["query"]) is int query)
                    AddSqlQuery(hit.Node, query, rule.Id, [.. rule.Tags]);
                else if (rule.Id == SqlBinding && hit.Matcher.CaptureFirstNode(hit.Rule.Captures["parameter"]) is int key &&
                    hit.Matcher.CaptureFirstNode(hit.Rule.Captures["value"]) is int value)
                {
                    var item = AddObservation(hit.Node, key, rule.Id, rule.Kind, rule.Capability, "parameter", rule.Cwe, rule.Tags,
                        "ast-grep 0.45.1", rule.Confidence);
                    item.Captures!.Add("value", Capture(value));
                    item.Context.Literals!.Add("value", Literal(value));
                }
            }
        }
        if (tree.Source.IndexOf("CommandText"u8) >= 0) CollectCommandText();
        if (!Imports("Dapper")) return;
        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            if (Kind(fn) != "member_access_expression") continue;
            string method = Name(fn).Split('<', 2)[0].Trim();
            if (method is not ("Query" or "QueryAsync" or "QueryFirst" or "QueryFirstAsync" or "QueryFirstOrDefault" or "QueryFirstOrDefaultAsync"
                or "QuerySingle" or "QuerySingleAsync" or "QuerySingleOrDefault" or "QuerySingleOrDefaultAsync" or "Execute" or "ExecuteAsync"
                or "ExecuteScalar" or "ExecuteScalarAsync" or "ExecuteReader" or "ExecuteReaderAsync" or "QueryMultiple" or "QueryMultipleAsync")) continue;
            string receiver = Text(tree.Field(fn, "expression")).Trim();
            if (!Identifier(receiver) || !DatabaseConnection(call, receiver)) continue;
            int arg = Named(tree.Field(call, "arguments")).FirstOrDefault(-1);
            int query = Kind(arg) == "argument" ? Named(arg).FirstOrDefault(-1) : arg;
            if (query < 0) continue;
            Dictionary<string, SourceMatch> captures = [];
            List<OperandFact> facts = [];
            int text = DefinitionText(query);
            DapperDefinition(call, text >= 0 ? text : query, captures, facts);
            AddSqlQuery(call, query, DapperQuery, ["database", "sql", "dapper", "typed-receiver"], captures: captures, facts: [.. facts]);
        }
    }

    private int DefinitionText(int expression)
    {
        if (Kind(expression) != "object_creation_expression" || Terminal(Text(tree.Field(expression, "type")).Trim()) != "CommandDefinition") return -1;
        int first = -1;
        foreach (int arg in Named(tree.Field(expression, "arguments")))
        {
            int value = Named(arg).LastOrDefault(arg);
            if (Name(arg) == "commandText") return value;
            if (first < 0) first = value;
        }
        return first;
    }

    private void CollectCommandText()
    {
        List<int> assignments = [];
        var storedTypes = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        for (int n = 0; n < tree.Count; n++)
        {
            if (Kind(n) != "assignment_expression") continue;
            int left = tree.Field(n, "left");
            if (Name(left) == "CommandType" && StoredValue(n) && CommandReceiver(left) is {} receiver)
            {
                if (!storedTypes.TryGetValue(receiver, out var types)) storedTypes.Add(receiver, types = []);
                types.Add(n);
            }
            else if ((Name(left) == "CommandText" || Text(left).Trim() == "CommandText") && Text(tree.Field(n, "operator")) is "=" or "+=") assignments.Add(n);
        }
        foreach (int n in assignments)
        {
            int left = tree.Field(n, "left"), query = tree.Field(n, "right");
            if (query < 0) continue;
            int scope = FlowScope(n);
            string? name = CommandReceiver(left);
            string kind;
            int creation = -1;
            bool stored;
            if (name != null)
            {
                if (DatabaseReceiver(n, name, true)) kind = "typed-receiver";
                else if (ExecutedFactory(n, name)) kind = "factory-created-receiver";
                else continue;
                stored = storedTypes.TryGetValue(name, out var types) && types.Exists(t => t >= scope && t < tree[scope].Next);
            }
            else
            {
                if (Text(left).Trim() != "CommandText") continue;
                creation = tree.Ancestors(n).FirstOrDefault(i => Kind(i) is "object_creation_expression" or "implicit_object_creation_expression", -1);
                if (creation < 0) continue;
                name = Text(tree.Field(creation, "type")).Trim();
                if (!DbType(name, true))
                {
                    int decl = FindAncestor(creation, "variable_declarator");
                    name = Text(tree.Field(FindAncestor(decl, "variable_declaration"), "type")).Trim();
                    if (!DbType(name, true)) continue;
                }
                kind = "typed-object-initializer";
                stored = IsStoredInitializer(creation);
            }
            List<string> tags = ["database", "sql", "ado-net", "command-text", kind, stored ? StoredProcedure : "query-role:sql-text"];
            if (Text(tree.Field(n, "operator")) == "+=") tags.Add("command-text-append");
            Dictionary<string, SourceMatch> captures = new() { ["command"] = Capture(left) with { Text = name } };
            List<OperandFact> facts = [];
            if (creation >= 0)
            {
                facts.Add(OriginFact("command", creation, "command_initializer"));
                if (tree[creation].End - tree[creation].Start <= 2048) captures["command_origin"] = Capture(creation);
            }
            else if (Text(left).Trim() == name + ".CommandText") DbLocalOrigin(n, query, name, "command", captures, facts);
            else facts.Add(BoundaryFact("command", left, "field_or_nonlocal_receiver"));
            AddSqlQuery(n, query, CommandText, tags, captures: captures, facts: [.. facts]);
        }

        bool ExecutedFactory(int site, string receiver)
        {
            if (!PriorDatabaseDeclarations(site, receiver).Any(n =>
            {
                int init = Initializer(n);
                if (init < 0) return false;
                if (Compact(Text(init)).Contains(".Database.GetDbConnection().CreateCommand(", StringComparison.Ordinal)) return true;
                for (int c = init; c < tree[init].Next; c++)
                {
                    if (Kind(c) != "invocation_expression") continue;
                    int fn = tree.Field(c, "function");
                    string obj = Text(tree.Field(fn, "expression")).Trim();
                    return Name(fn) == "CreateCommand" && Identifier(obj) && DatabaseConnection(n, obj);
                }
                return false;
            })) return false;
            int scope = FlowScope(site);
            foreach (int call in invocations)
            {
                if (tree[call].Start <= tree[site].End || call >= tree[scope].Next) continue;
                int fn = tree.Field(call, "function");
                if (Text(tree.Field(fn, "expression")).Trim() == receiver && Name(fn) is "ExecuteReader" or "ExecuteReaderAsync" or "ExecuteNonQuery" or
                    "ExecuteNonQueryAsync" or "ExecuteScalar" or "ExecuteScalarAsync" or "ExecuteXmlReader" or "ExecuteXmlReaderAsync") return true;
            }
            return false;
        }
    }

    private string? CommandReceiver(int left)
    {
        if (Kind(left) != "member_access_expression") return null;
        int obj = tree.Field(left, "expression");
        string text = Text(obj).Trim();
        if (Identifier(text)) return text;
        return Kind(obj) == "member_access_expression" && Text(tree.Field(obj, "expression")).Trim() == "this" && Identifier(Name(obj)) ? Name(obj) : null;
    }
}
