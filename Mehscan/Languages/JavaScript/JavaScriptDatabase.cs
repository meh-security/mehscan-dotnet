namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private bool AcceptDatabase(int receiver)
    {
        string name = Member(receiver);
        if (name is "pool" or "connection" or "sequelize" or "prisma" || name.EndsWith(".sequelize", StringComparison.Ordinal)) return true;
        if (ValueBinding(receiver) is not {} binding) return false;
        int value = binding.Value;
        if (Kind(value) == "await_expression") value = Children(value).FirstOrDefault(-1);
        if (Kind(value) is not ("new_expression" or "call_expression")) return false;
        var target = Resolve(Member(Callee(value)), value);
        if (target.Name == null || Lookup(Member(Callee(value)).Split('.')[0], value)?.Target == null) return false;
        return target.Name is "pg.Pool" or "pg.Client" or "mysql.createPool" or "mysql2.createPool" or "mysql2/promise.createPool"
            or "mysql.createConnection" or "mysql2.createConnection" or "mysql2/promise.createConnection" or "sequelize.Sequelize"
            or "@prisma/client.PrismaClient" or "better-sqlite3" or "knex" or "mssql.ConnectionPool";
    }

    private bool AngularSanitizer(int receiver)
    {
        string name = Text(receiver).Split('.')[^1];
        var types = importedTypes.Where(p => p.Value == "@angular/platform-browser.DomSanitizer").Select(p => p.Key).ToHashSet();
        if (types.Count == 0) return false;
        for (int i = 1; i < tree.Count; i++)
        {
            int declared = Field(i, "name");
            if (declared < 0) declared = Field(i, "pattern");
            if (Text(declared) != name) continue;
            if (types.Contains(Compact(Text(Field(i, "type"))).TrimStart(':'))) return true;
            int value = Field(i, "value");
            if (Kind(value) == "call_expression" && Member(Callee(value)) == "inject" &&
                types.Contains(Text(Children(Field(value, "arguments")).FirstOrDefault(-1)))) return true;
        }
        return false;
    }

    private OperandFact[]? DatabaseFacts(int n, Dictionary<string, int> operands, Dictionary<string, SourceMatch> captures,
        Dictionary<string, LiteralFact> facts, List<string> tags)
    {
        tags.Add("query-role:sql-text");
        if (!captures.TryGetValue("query", out var query)) return null;
        int node = operands["query"];
        var literal = facts["query"];
        if (Kind(node) == "identifier" && Lookup(Text(node), node) is { Value: >= 0 } local && Scope(node) == Scope(local.Declaration))
        {
            int lastWrite = writes.GetValueOrDefault(Text(node), []).LastOrDefault(w => w < n && w > local.Declaration && Scope(w) == Scope(n), -1);
            int initial = lastWrite >= 0 ? Field(lastWrite, "right") : local.Value;
            if (Kind(initial) == "string") return LocalFacts();
        }
        if (tags.Contains("mysql-instance") && Kind(node) == "identifier" && ValueBinding(node) is {} binding)
        {
            if (Scope(node) != Scope(binding.Declaration)) literal = Unknown;
            else if (Kind(binding.Value) is "template_string" or "binary_expression")
            {
                var refs = Subtree(binding.Value).Where(i => Kind(i) is "identifier" or "property_identifier").Select(Text).Distinct().ToArray();
                if (refs.Length > 0)
                {
                    tags.AddRange(["dynamic-query-composition", "review-origin:decision-critical", "query-composition:bounded-local-alias", "dynamic-origin:local-expression"]);
                    captures["dynamic_operand"] = new(refs[0], query.Location);
                    captures["dynamic_operands"] = new(string.Join(", ", refs), query.Location);
                    captures["query_composition"] = query;
                    return LocalFacts();
                }
            }
        }
        if (literal.State == "partial")
        {
            tags.AddRange(["dynamic-query-composition", "review-origin:decision-critical", "query-composition:partial-literal", "dynamic-origin:local-expression"]);
            string[] refs = literal.References ?? [query.Text.Trim()];
            captures["dynamic_operand"] = new(refs[0], query.Location);
            captures["dynamic_operands"] = new(string.Join(", ", refs), query.Location);
            captures["query_composition"] = query;
        }
        else if (literal.State != "known")
        {
            tags.AddRange(["dynamic-query-operand", "review-origin:decision-critical", "query-operand:nonliteral", "dynamic-origin:unknown"]);
            captures["dynamic_operand"] = query;
        }
        return Kind(node) == "identifier" ? LocalFacts() : null;

        OperandFact[] LocalFacts()
        {
            List<OperandFact> origins = [];
            int value = LocalOperand(node, "query", origins);
            if (value >= 0 && Kind(value) != "object") origins.Add(Boundary("query", value, "one_object_initializer"));
            return [.. origins];
        }
    }
}

internal sealed partial class JavaScriptDocument
{
    private const string Js2Engine = "ast-grep 0.45.1 + bounded-node-js2-server";

    private void CollectMySql()
    {
        if (!moduleNames.Contains("mysql") && !moduleNames.Contains("mysql2")) return;
        foreach (int call in calls)
        {
            int fn = Callee(call);
            if (Kind(fn) != "member_expression" || Text(Field(fn, "property")) != "query") continue;
            int receiver = Field(fn, "object");
            if (Kind(receiver) == "call_expression" && Text(Field(Callee(receiver), "property")) == "promise")
                receiver = Field(Callee(receiver), "object");
            if (Kind(receiver) != "identifier" || ValueBinding(receiver) is not {} b || Kind(b.Value) != "call_expression") continue;
            if (Resolve(Member(Callee(b.Value)), b.Value).Name is not ("mysql.createConnection" or "mysql2.createConnection")) continue;
            var args = Children(Field(call, "arguments")).ToArray();
            if (args.Length == 0 || !ValidSite(call)) continue;
            var generic = (Label + "-database-query", call);
            observations.Remove(generic);
            operandsBySite.Remove(generic);
            bool parameters = args.Length > 1 && !Function(Kind(args[1]));
            Dictionary<string, int> operands = new() { ["query"] = args[0] };
            List<string> tags = ["database", "sql", "mysql-instance"];
            if (parameters) { operands["parameters"] = args[1]; tags.Add("parameter-values-observed"); }
            var symbol = new ResolvedSymbol("mysql2.Connection.query", Compact(Text(fn)), "alias", "high");
            Procedural(call, "mysql-query", "sink", "database_query", operands, ["CWE-89"], [.. tags], "high", Js2Engine, symbol);
            var key = (Label + "-mysql-query", call);
            var item = observations[key];
            var facts = DatabaseFacts(call, operands, item.Captures!, operands.ToDictionary(p => p.Key, p => Literal(p.Value)), tags);
            if (parameters) tags.Add("query-bindings:separate");
            observations[key] = item with { Tags = [.. tags], Context = item.Context with { OperandFacts = facts } };
            if (parameters) Procedural(args[1], "mysql-parameterization-control", "sanitizer", "sql_parameterization",
                new() { ["query"] = args[0], ["values"] = args[1] }, ["CWE-89"], ["database", "mysql", "parameterized", "control"],
                "high", Js2Engine, symbol with { Observed = Text(receiver) + ".query" });
        }
    }
}

internal sealed partial class JavaScriptDocument
{
    private void CollectPostgres()
    {
        if (!moduleNames.Contains("postgres")) return;
        foreach (int n in calls)
        {
            int fn = Callee(n);
            int receiver = Field(fn, "object");
            if (Text(Field(fn, "property")) != "unsafe" || Kind(receiver) != "identifier" || ValueBinding(receiver) is not {} binding ||
                Kind(binding.Value) != "call_expression" || Resolve(Member(Callee(binding.Value)), binding.Value).Name != "postgres") continue;
            int query = Children(Field(n, "arguments")).FirstOrDefault(-1);
            if (query < 0 || !ValidSite(n)) continue;
            List<string> tags = ["database", "sql", "postgres-js", "unsafe-query", "query-role:sql-text"];
            Procedural(n, "postgres-js-unsafe-query", "sink", "database_query", new() { ["query"] = query }, ["CWE-89"], [.. tags],
                "high", Js2Engine, new("postgres.Sql.unsafe", Member(fn), "alias", "high"));
            QueryComposition((Label + "-postgres-js-unsafe-query", n), query, tags);
        }
    }

    private void QueryComposition((string Id, int Node) key, int query, List<string> tags)
    {
        var item = observations[key];
        var captures = item.Captures!;
        int value = query;
        if (Kind(value) == "identifier" && ValueBinding(value) is {} binding && Scope(value) == Scope(binding.Declaration)) value = binding.Value;
        if (Kind(value) is "template_string" or "binary_expression" && Literal(value).State == "partial")
        {
            var references = new List<string>();
            for (int i = value + 1; i < tree[value].Next; i++)
            {
                if (Kind(i) != "identifier") continue;
                if (Kind(value) == "template_string" && tree.Ancestors(i).FirstOrDefault(n => Kind(n) == "template_substitution", -1) is int part && part >= 0)
                {
                    references.Add(Text(i));
                    i = tree[part].Next - 1;
                }
                else references.Add(Text(i));
            }
            if (references.Count > 0)
            {
                var location = Location(value);
                captures["dynamic_operand"] = new(references[0], location);
                captures["dynamic_operands"] = new(string.Join(", ", references.Distinct()), location);
                captures["query_composition"] = Capture(value);
                tags.AddRange(["dynamic-query-composition", "review-origin:decision-critical", value == query ?
                    "query-composition:inline-expression" : "query-composition:bounded-local-alias", "dynamic-origin:local-expression"]);
            }
        }
        else if (Kind(query) != "string" && Literal(query).Value is not StringLiteral)
        {
            captures["dynamic_operand"] = Capture(query);
            tags.AddRange(["dynamic-query-operand", "review-origin:decision-critical", "query-operand:nonliteral", "dynamic-origin:unknown"]);
        }
        observations[key] = item with { Tags = [.. tags] };
    }
}

internal sealed partial class JavaScriptDocument
{
    private void CollectGraphQlAndMongo()
    {
        if (!UsesMongoDriver && !moduleNames.Contains("express-graphql")) return;
        var resolvers = new HashSet<int>();
        foreach (int call in calls)
        {
            int fn = Callee(call), arg = Children(Field(call, "arguments")).FirstOrDefault(-1);
            if (UsesMongoDriver && Text(Field(fn, "property")) == "find" && PropertyValue(arg, "$where") is int query && query >= 0)
                Procedural(call, "mongodb-where-query", "sink", "database_query", new() { ["nosql_query"] = query }, ["CWE-943"],
                    ["database", "mongodb", "where-javascript"], "high", Js2Engine,
                    new("mongodb.Collection.find", Compact(Text(fn)), "imported_namespace", "high"));
            if (Resolve(Member(fn), call).Name is not ("express-graphql.graphqlHTTP" or "express-graphql")) continue;
            int root = PropertyValue(arg, "rootValue");
            if (Kind(root) == "identifier" && ValueBinding(root) is {} binding) root = binding.Value;
            if (Kind(root) != "object") continue;
            foreach (int prop in Children(root))
            {
                int resolver = Kind(prop) == "pair" ? Field(prop, "value") : prop;
                if (Function(Kind(resolver))) resolvers.Add(resolver);
                else if (Lookup(Text(resolver), resolver) is {} b)
                {
                    int target = Function(Kind(b.Declaration)) ? b.Declaration : b.Value;
                    if (Function(Kind(target))) resolvers.Add(target);
                }
            }
        }
        foreach (int fn in resolvers)
        {
            foreach (int n in BodyNodes(fn).Where(i => Kind(i) == "member_expression"))
            {
                int receiver = Field(n, "object");
                string property = Text(Field(n, "property"));
                if (Kind(receiver) != "identifier" || Lookup(Text(receiver), receiver)?.Declaration != fn ||
                    property is "user" or "request" or "context" or "headers") continue;
                Procedural(n, "graphql-resolver-argument-source", "source", "http_request_data", new() { ["value"] = n },
                    [], ["graphql", "resolver-argument", "field:" + property], "high", Js2Engine);
            }
        }
    }
}
