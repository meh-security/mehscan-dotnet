namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string ObjectInputEngine = "ast-grep 0.45.1 + bounded-node-object-input";
    internal bool UsesMongoDriver => moduleNames.Contains("mongodb");

    internal IEnumerable<(string Model, string Field)> ObjectModels(bool disclosure = false)
    {
        for (int n = 1; n < tree.Count; n++)
        {
            int definition;
            string model;
            switch (Kind(n))
            {
                case "interface_declaration":
                    model = Text(Field(n, "name"));
                    definition = Field(n, "body");
                    break;
                case "call_expression" when Text(Field(Callee(n), "property")) == "init":
                    model = ModelName(Member(Field(Callee(n), "object")));
                    definition = Children(Field(n, "arguments")).FirstOrDefault(-1);
                    break;
                default: continue;
            }
            if (model.Length == 0) continue;
            foreach (int member in Children(definition))
            {
                string key = Text(Field(member, Kind(member) == "pair" ? "key" : "name")).Trim('"', '\'');
                string normalized = key.Replace("_", "").ToLowerInvariant();
                if (disclosure)
                {
                    if (normalized is "password" or "passwordhash" or "passwd" or "accesstoken" or "refreshtoken" or "sessiontoken" or "deluxetoken"
                        or "totpsecret" or "mfasecret" or "twofactorsecret" or "recoverycode" or "recoverycodes" or "apikey" or "clientsecret" or "privatekey") yield return (model, key);
                }
                else if (normalized is "role" or "roles" or "admin" or "isadmin" or "permissions"
                    or "privileges" or "verified" or "emailverified" or "isactive" or "balance" or "credit" or "userid" or "ownerid" or "accountid" or "tenantid")
                    yield return (model, key);
            }
        }
    }

    private static string ModelName(string receiver)
    {
        string name = receiver.Split('.')[^1];
        return name.EndsWith("Model", StringComparison.Ordinal) ? name[..^5] : name;
    }

    private void ObjectPair(int input, int origin, int sink, string sourceRule, string sinkRule, string role,
        string cwe, string[] tags)
    {
        if (!ValidSite(input) || !ValidSite(sink) || observations.ContainsKey((Label + "-" + sinkRule, sink))) return;
        Procedural(input, sourceRule, "source", "http_request_data", new() { ["name"] = input, ["origin"] = origin },
            ["CWE-20"], ["http", "request", "bounded-object-input"], "medium", ObjectInputEngine);
        var sourceKey = (Label + "-" + sourceRule, input);
        var item = observations[sourceKey] with { EnclosingSymbol = Enclosing(sink) };
        observations[sourceKey] = item;
        Procedural(sink, sinkRule, "sink", cwe == "CWE-943" ? "database_query" : "resource_access",
            new() { [role] = input, ["operation"] = sink }, [cwe], tags, "medium", ObjectInputEngine);
        var sinkKey = (Label + "-" + sinkRule, sink);
        var related = observations[sinkKey] with { RelatedEvidence = [item.Id] };
        if (role == "nosql_query")
        {
            related.Captures!["dynamic_operand"] = Capture(input);
            related = related with { Tags = [.. related.Tags, "dynamic-nosql-structure", "nosql-structure:unknown-document-structure", "review-origin:decision-critical", "review-language:" + Label] };
        }
        observations[sinkKey] = related;
        string reason = cwe switch
        {
            "CWE-943" => "request value reaches a NoSQL selector",
            "CWE-915" => "request object reaches a model with security-sensitive writable fields",
            _ => "request-controlled key reaches a prototype-bearing dynamic write"
        };
        if (item.Context.Reachability.State == "reachable" && related.Context.Reachability.State == "reachable")
            Paths.Add(MakePath(item, related, [new("alias", related.Location, null, reason)], null, [cwe], false, "node_object_input_relationship_is_syntactic"));
    }

    private static bool RequestField(string member)
    {
        var path = member.Split('.');
        return path.Length >= 3 && path[0] is ("req" or "request") && path[1] is ("body" or "query" or "params");
    }

    private (int Use, int Origin, bool Scalar)? ObjectRequest(int expression, bool interpolation = false)
    {
        if (expression < 0) return null;
        foreach (int use in Enumerable.Range(expression, tree[expression].Next - expression)
            .Where(n => Kind(n) is "identifier" or "member_expression")
            .OrderBy(n => tree[n].End - tree[n].Start))
        {
            if (RequestField(Member(use, unwrapTypeSyntax: true))) return (use, use, false);
            if (Kind(use) != "identifier") continue;
            int current = use;
            bool scalar = false;
            for (int depth = 0; depth <= 4 && ValueBinding(current) is {} b && b.Value >= 0; depth++)
            {
                current = RuntimeOperand(b.Value);
                if (Kind(current) == "call_expression")
                {
                    if (BuiltinScalarConversion(current) is not {} name) break;
                    // A number cannot supply query syntax. A string can still supply text to an interpolated predicate.
                    scalar |= name != "String" || !interpolation;
                    current = RuntimeOperand(Children(Field(current, "arguments")).FirstOrDefault(-1));
                }
                string member = Member(current, unwrapTypeSyntax: true);
                if (RequestField(member) || member is "req.body" or "request.body") return (use, current, scalar);
                if (Kind(current) != "identifier") break;
            }
        }
        return null;
    }

    private string? BuiltinScalarConversion(int call)
    {
        int callee = Callee(call);
        if (Kind(callee) != "identifier") return null;
        string name = Text(callee);
        return name is ("Number" or "parseInt" or "parseFloat" or "String") && Lookup(name, callee) == null &&
            !writes.GetValueOrDefault(name, []).Any(w => w < callee) ? name : null;
    }

    private bool RejectsObjectKey(int sink, int use, int origin, bool prototype)
    {
        int scope = Scope(sink);
        for (int n = scope; n < sink; n++)
        {
            if (Kind(n) != "if_statement" || scope != Scope(n) || tree[n].Next > sink || ExitReason(Field(n, "consequence"), 0) == null) continue;
            string test = Compact(Text(Field(n, "condition"))).Replace('"', '\'');
            if (prototype)
            {
                if (test.Contains(Text(use)) && test.Contains("__proto__") && test.Contains("prototype") && test.Contains("constructor")) return true;
            }
            else if (new[] { use, origin }.Any(i => test.Contains("typeof" + Compact(Text(i)) + "!=='string'") ||
                test.Contains("typeof" + Compact(Text(i)) + "!='string'"))) return true;
        }
        return false;
    }

    private int RequestBody(int value)
    {
        if (Member(value) is "req.body" or "request.body") return value;
        if (Kind(value) != "object") return -1;
        return Children(value).Where(n => Kind(n) == "spread_element").SelectMany(Children)
            .FirstOrDefault(n => Member(n) is "req.body" or "request.body", -1);
    }

    internal void CollectObjectInput(ILookup<string, string> models, bool mongoDriver)
    {
        if (("/" + path).Contains("/data/static/codefixes/", StringComparison.OrdinalIgnoreCase)) return;
        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) == "assignment_expression")
            {
                int left = Field(n, "left");
                if (Kind(left) == "subscript_expression") Prototype(n, Field(left, "object"), Field(left, "index"));
                continue;
            }
            if (Kind(n) == "variable_declarator" && RequestBody(Field(n, "value")) is int request && request >= 0)
            {
                string declared = Compact(Text(Field(n, "type"))).TrimStart(':');
                if (models.Contains(declared) && calls.Any(c => c > n && Scope(c) == Scope(n) && Text(Field(Callee(c), "property")) is ("push" or "save" or "insert")
                    && Children(Field(c, "arguments")).Any(a => Kind(a) == "identifier" && Lookup(Text(a), a)?.Declaration == n)))
                    Mass(request, Field(n, "value"), declared, "typed-object-spread", "bounded-persistence-use");
                continue;
            }
            if (Kind(n) != "call_expression") continue;
            int fn = Callee(n), receiver = Field(fn, "object");
            string name = Member(fn), method = Text(Field(fn, "property"));
            var args = Children(Field(n, "arguments")).ToArray();
            if (args.Length == 0) continue;
            int first = args[0];
            if (method is "create" or "build" or "update")
            {
                string model = ModelName(Member(receiver));
                int body = RequestBody(first);
                if (body >= 0 && models.Contains(model)) Mass(body, n, model, "model-write");
            }
            if (name == "finale.resource" && args.Length == 1 && models.Contains("User")) Generated(n, first);
            if ((method is "find" or "findOne" or "update" or "remove" or "delete") && Kind(first) == "object" &&
                !observations.ContainsKey((Label + "-" + MongoFindRule, n)) &&
                (Text(receiver).EndsWith("collection", StringComparison.OrdinalIgnoreCase) || Text(receiver).Contains(".collection(")))
            {
                int selector = Children(first).LastOrDefault(p => Text(Field(p, "key")).Trim('"', '\'') == "$where", -1);
                bool where = selector >= 0;
                if (ObjectRequest(first, where) is not {} input)
                {
                    if (where) CollectConditionalNoSqlReview(n, Field(selector, "value"));
                    continue;
                }
                if (where && mongoDriver || input.Scalar ||
                    !where && Member(input.Origin).Contains(".params.") || RejectsObjectKey(n, input.Use, input.Origin, false)) continue;
                ObjectPair(input.Use, input.Origin, n, "nosql-request-value", "nosql-query-selector", "nosql_query", "CWE-943",
                    ["nosql", "query-selector", "operation:" + method, where ? "javascript-predicate" : "operator-capable-value"]);
            }
            if (args.Length >= 3 && name is ("_.set" or "lodash.set" or "set")) Prototype(n, first, args[1]);
            if (args.Length >= 2 && Resolve(name, n).Name == "lodash.merge" && ObjectRequest(args[1]) is {} merge)
                ObjectPair(merge.Use, merge.Origin, n, "prototype-key-request-value", "prototype-pollution-dynamic-write", "property_key", "CWE-1321",
                    ["prototype-pollution", "lodash-merge", "request-controlled-source-object", "dependency-version-sensitive", "affected-before-lodash-4.17.11"]);
        }

        void Mass(int body, int sink, string model, params string[] tags) =>
            ObjectPair(body, body, sink, "mass-assignment-request-body", "mass-assignment-sensitive-model", "assigned_fields", "CWE-915",
                ["mass-assignment", .. tags, "model:" + model, "sensitive-fields:" + string.Join(',', models[model].Distinct().Order(StringComparer.Ordinal))]);

        void Prototype(int n, int target, int key)
        {
            if (Kind(target) != "identifier" || ObjectRequest(key) is not {} input || RejectsObjectKey(n, key, input.Origin, true)) return;
            if (ValueBinding(target) is {} b && Compact(Text(b.Value)) == "Object.create(null)") return;
            ObjectPair(input.Use, input.Origin, n, "prototype-key-request-value", "prototype-pollution-dynamic-write", "property_key", "CWE-1321",
                ["prototype-pollution", "dynamic-property-write", "target:" + Text(target)]);
        }

        void Generated(int n, int config)
        {
            if (Kind(config) != "object" || !Children(config).Any(i => Kind(i) == "shorthand_property_identifier" && Text(i) == "model")
                || !Text(PropertyValue(config, "endpoints")).Contains("/api/${name}s")) return;
            var routes = calls.Where(c => Member(Callee(c)) == "app.post").Select(c => Children(Field(c, "arguments")).ToArray())
                .Where(a => a.Length >= 2 && QuotedRoute(a[0]) == "/api/Users").ToArray();
            if (routes.Length == 0 || routes.Any(a => a.Skip(1).Any(v => Kind(v) == "call_expression" && Member(Callee(v)) == "security.denyAll"))) return;
            for (int i = 1; i < tree.Count; i++)
            {
                if (Kind(i) != "object" || QuotedRoute(PropertyValue(i, "name")) != "User" || Member(PropertyValue(i, "model")) != "UserModel") continue;
                int excluded = PropertyValue(i, "exclude");
                if (Kind(excluded) != "array") continue;
                var exposed = models["User"].Except(Children(excluded).Select(QuotedRoute), StringComparer.OrdinalIgnoreCase).Order(StringComparer.Ordinal).ToArray();
                if (exposed.Length > 0) ObjectPair(config, config, n, "generated-resource-request-body", "generated-resource-mass-assignment",
                    "assigned_fields", "CWE-915", ["mass-assignment", "generated-rest-resource", "model:User", "sensitive-fields:" + string.Join(',', exposed), "route:POST /api/Users"]);
                return;
            }
        }
    }
}
