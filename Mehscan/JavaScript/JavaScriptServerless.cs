using AstGrep;

namespace Mehscan;

internal sealed record JavaScriptRoute(string Method, string Path, string Access = "unknown", string[]? Guards = null);

internal sealed partial class JavaScriptDocument
{
    private const string ServerlessEngine = "ast-grep 0.45.1 + bounded-serverless-boundary";
    private readonly Dictionary<string, string> importedTypes = new(StringComparer.Ordinal);
    private static readonly Dictionary<string, string> RequestTypes = new(StringComparer.Ordinal)
    {
        ["aws-lambda.APIGatewayProxyEvent"] = "aws-lambda", ["aws-lambda.APIGatewayProxyEventV2"] = "aws-lambda",
        ["aws-lambda.APIGatewayEvent"] = "aws-lambda", ["aws-lambda.ALBEvent"] = "aws-lambda",
        ["@azure/functions.HttpRequest"] = "azure-functions", ["@vercel/node.VercelRequest"] = "vercel",
        ["next/server.NextRequest"] = "nextjs-app-router", ["next.NextApiRequest"] = "nextjs-pages-api"
    };

    private string ImportedType(string type)
    {
        int dot = type.IndexOf('.');
        return dot >= 0 && importedTypes.TryGetValue(type[..dot], out var module)
            ? module + type[dot..] : importedTypes.GetValueOrDefault(type, type);
    }
    private string? Flavor(string annotation)
    {
        string type = Compact(annotation).TrimStart(':');
        if (type.Contains('|')) return null;
        return type.Split('&').Select(t => RequestTypes.GetValueOrDefault(ImportedType(t.Split('<')[0]))).FirstOrDefault(s => s != null);
    }
    private string FunctionName(int n)
    {
        int name = Field(n, "name");
        if (name < 0 && Kind(tree[n].Parent) == "variable_declarator") name = Field(tree[n].Parent, "name");
        return Text(name);
    }
    private static string Normalize(string value) => Compact(value).Replace("?.", ".");
    private static bool Verb(string name) => name is "GET" or "POST" or "PUT" or "PATCH" or "DELETE" or "HEAD" or "OPTIONS";
    private string? NextAppPath()
    {
        int start = path.LastIndexOf("/app/", StringComparison.Ordinal);
        if (start < 0 || !path.EndsWith("/route.ts") && !path.EndsWith("/route.tsx")) return null;
        int end = path.LastIndexOf('/');
        return end < start + 5 ? null : "/" + string.Join('/', path[(start + 5)..end].Split('/').Where(s => !s.StartsWith('(') && !s.StartsWith('@')));
    }
    private string? NextPagesPath()
    {
        string relative = "/" + path;
        int start = relative.LastIndexOf("/pages/api/", StringComparison.Ordinal);
        if (start < 0) return null;
        string name = Path.ChangeExtension(relative[(start + 11)..], null);
        return "/api/" + (name.EndsWith("/index") ? name[..^6] : name);
    }
    private IEnumerable<int> BodyNodes(int fn)
    {
        for (int i = fn + 1; i < tree[fn].Next; i++)
        {
            if (Function(Kind(i))) { i = tree[i].Next - 1; continue; }
            yield return i;
        }
    }
    private void CollectServerless()
    {
        bool typed = tree.Language != Language.Javascript;
        if (typed && !importedTypes.Values.Any(v => v.StartsWith("aws-lambda") || v.StartsWith("@azure/functions") ||
            v.StartsWith("@vercel/node") || v.StartsWith("next.") || v.StartsWith("next/server") || v == "next")) return;
        var azure = new Dictionary<int, JavaScriptRoute>();
        var handlers = new Dictionary<string, JavaScriptRoute>(StringComparer.Ordinal);
        var typeAliases = new List<int>();
        for (int n = 1; n < tree.Count; n++)
            if (Kind(n) is "type_alias_declaration" or "interface_declaration") typeAliases.Add(n);
        for (int pass = 0; pass < 2; pass++)
            foreach (int n in typeAliases)
            {
                int value = Field(n, "value");
                if (value < 0) value = Children(n).Where(i => Kind(i) == "extends_type_clause").SelectMany(Children).FirstOrDefault(-1);
                string type = ImportedType(Text(value));
                if (RequestTypes.ContainsKey(type)) importedTypes[Text(Field(n, "name"))] = type;
            }
        foreach (int c in calls)
        {
            if (Resolve(Member(Callee(c)), c).Name != "@azure/functions.app.http") continue;
            var args = Children(Field(c, "arguments")).Take(2).ToArray();
            if (args.Length < 2) continue;
            int options = args[1], handler = PropertyValue(options, "handler");
            string? Quoted(int n) => Kind(n) == "string" ? Module(n) : null;
            string method = string.Join('|', Children(PropertyValue(options, "methods")).Select(Quoted).OfType<string>().Select(s => s.ToUpperInvariant()));
            var route = new JavaScriptRoute(method.Length == 0 ? "ANY" : method, "/" + (Quoted(PropertyValue(options, "route")) ?? Quoted(args[0]) ?? "<dynamic>"),
                Guards: ["azure_auth_level:" + (Quoted(PropertyValue(options, "authLevel")) ?? "unknown")]);
            if (Function(Kind(handler))) azure[handler] = route;
            else if (Kind(handler) == "identifier") handlers[Text(handler)] = route;
        }
        for (int fn = 1; fn < tree.Count; fn++)
        {
            if (!Function(Kind(fn))) continue;
            int param = Children(Field(fn, "parameters")).FirstOrDefault(-1);
            if (param < 0) continue;
            int pattern = Field(param, "pattern");
            if (pattern < 0) pattern = param;
            if (Kind(pattern) is not ("identifier" or "object_pattern")) continue;
            string name = FunctionName(fn), request = Kind(pattern) == "identifier" ? Text(pattern) : "";
            bool exported = tree.Ancestors(fn).Take(3).Any(i => Kind(i) == "export_statement");
            string? commonJsName = null;
            string? flavor = Flavor(Text(Field(param, "type")));
            var route = azure.GetValueOrDefault(fn) ?? handlers.GetValueOrDefault(name);
            if (route != null) flavor = "azure-functions";
            else if (typed)
            {
                if (!exported) continue;
                if (Verb(name) && NextAppPath() != null && importedTypes.Values.Contains("next/server.NextResponse")) flavor = "nextjs-app-router";
                if (Kind(tree[fn].Parent) == "variable_declarator" && ImportedType(Compact(Text(Field(tree[fn].Parent, "type"))).TrimStart(':')) is
                    "aws-lambda.APIGatewayProxyHandler" or "aws-lambda.APIGatewayProxyHandlerV2") flavor = "aws-lambda";
            }
            else if (exported && NextPagesPath() != null && tree.Ancestors(fn).Any(i => Kind(i) == "export_statement" && Children(i).Any() &&
                tree.Children(i).Any(k => Kind(k) == "default"))) flavor = "nextjs-pages-api";
            else if (Kind(tree[fn].Parent) == "assignment_expression" && Field(tree[fn].Parent, "right") == fn)
            {
                string lhs = Member(Field(tree[fn].Parent, "left"));
                string[] parts = lhs.Split('.');
                if ((parts is ["exports", _] or ["module", "exports", _]) && request.Length != 0 &&
                    AwsFunctions(fn, request).Any(f => BodyNodes(f.Node).Any(i => Kind(i) == "member_expression" && RequestField("aws-lambda", Member(i), f.Request, false) != null)))
                { flavor = "aws-lambda"; commonJsName = parts[^1]; }
            }
            route ??= flavor switch
            {
                "aws-lambda" => new("ANY", "<api-gateway-route>"), "vercel" => new("ANY", "<vercel-function>"),
                "nextjs-app-router" when Verb(name) => new(name, NextAppPath() ?? "<next-app-route>"),
                "nextjs-pages-api" => new("ANY", NextPagesPath() ?? "<next-api-route>"), _ => null
            };
            if (route == null || flavor == null) continue;
            if (flavor is "nextjs-app-router" or "nextjs-pages-api")
                route = NextAccess(fn, route, request, flavor == "nextjs-pages-api");
            AddServerless(fn, "route", route.Path, flavor, route, null, commonJsName);
            if (commonJsName != null)
            {
                foreach (var f in AwsFunctions(fn, request)) CollectAws(f.Node, f.Request, route, f.Node == fn);
                continue;
            }
            var values = new Dictionary<string, (int Node, string Field)>(StringComparer.Ordinal);
            void BindFields(int pat, string? fixedField)
            {
                foreach (int part in Children(pat))
                {
                    int key = Kind(part) == "pair_pattern" ? Field(part, "key") : part;
                    int local = Kind(part) == "pair_pattern" ? Field(part, "value") : part;
                    string field = Text(key);
                    if (fixedField == null && RequestField(flavor, "r." + field, "r", false) == null) continue;
                    if (Kind(local) is "identifier" or "shorthand_property_identifier_pattern") values[Text(local)] = (local, fixedField ?? field);
                }
            }
            if (request.Length == 0) BindFields(pattern, null);
            if (flavor == "nextjs-app-router")
            {
                int context = Children(Field(fn, "parameters")).Skip(1).FirstOrDefault(-1);
                foreach (int part in Children(Field(context, "pattern")))
                {
                    int key = Kind(part) == "pair_pattern" ? Field(part, "key") : part;
                    int local = Kind(part) == "pair_pattern" ? Field(part, "value") : part;
                    if (Text(key) == "params") values[Text(local)] = (local, "params");
                }
            }
            foreach (int n in BodyNodes(fn))
            {
                int parent = tree[n].Parent;
                if (Kind(n) == "variable_declarator" && request.Length > 0)
                {
                    int local = Field(n, "name"), rhs = Field(n, "value");
                    string value = Normalize(Text(rhs));
                    if (value == request && Kind(local) == "object_pattern") BindFields(local, null);
                    if (flavor == "nextjs-app-router" && value.Replace("await", "") is var body && (body == request + ".json()" || body == request + ".formData()"))
                    {
                        if (Kind(local) == "object_pattern") BindFields(local, "body");
                        if (Kind(local) == "identifier") values[Text(local)] = (local, "body");
                    }
                }
                if (Kind(n) == "identifier" && values.TryGetValue(Text(n), out var bound) && bound.Node != n &&
                    Field(parent, "name") != n && Field(parent, "key") != n) AddServerless(n, "value", Text(n), flavor, route, bound.Field, null);
                if (request.Length == 0 || Kind(n) is not ("member_expression" or "subscript_expression" or "call_expression")) continue;
                bool call = Kind(n) == "call_expression";
                string observed = Normalize(Text(call ? Callee(n) : n));
                string? field = RequestField(flavor, observed, request, call);
                if (field == null && call && flavor == "nextjs-app-router" && Text(Field(Callee(n), "property")) == "get")
                {
                    int receiver = Field(Callee(n), "object");
                    if (Lookup(Text(receiver), n) is {} alias && Kind(alias.Declaration) == "variable_declarator")
                    {
                        string init = Normalize(Text(Field(alias.Declaration, "value")));
                        if (init == "await" + request + ".formData()") field = "body";
                        if (init == "newURL(" + request + ".url)" && Kind(Field(alias.Declaration, "name")) == "object_pattern" &&
                            Children(Field(alias.Declaration, "name")).Any(p => Text(p) == "searchParams" && Text(receiver) == "searchParams" ||
                                Kind(p) == "pair_pattern" && Text(Field(p, "key")) == "searchParams" && Text(Field(p, "value")) == Text(receiver))) field = "query";
                    }
                }
                if (field == null || !call && (Callee(parent) == n || Kind(parent) is "member_expression" or "subscript_expression" &&
                    RequestField(flavor, Normalize(Text(parent)), request, false) != null)) continue;
                AddServerless(n, "value", observed, flavor, route, field, null);
            }
            if (flavor == "nextjs-app-router") CollectNextResponse(fn, request, route);
        }
    }

    private static string? RequestField(string flavor, string observed, string request, bool call)
    {
        if (!observed.StartsWith(request + ".", StringComparison.Ordinal)) return null;
        string tail = observed[(request.Length + 1)..];
        if (call)
        {
            if (flavor is not ("azure-functions" or "nextjs-app-router")) return null;
            if (tail is "json" or "text" or "formData" or "arrayBuffer" or "blob") return "body";
            if (tail.StartsWith("headers.get")) return "headers";
            if (flavor == "azure-functions" && tail.StartsWith("query.get") || flavor == "nextjs-app-router" && tail.StartsWith("nextUrl.searchParams.get")) return "query";
            return flavor == "nextjs-app-router" && tail.StartsWith("cookies.get") ? "cookies" : null;
        }
        return (flavor, tail.Split('.', '[')[0]) switch
        {
            (_, "headers") or ("aws-lambda", "multiValueHeaders") => "headers",
            ("aws-lambda", "queryStringParameters" or "rawQueryString") or ("nextjs-app-router", "nextUrl") => "query",
            ("aws-lambda", "pathParameters" or "rawPath") or ("azure-functions", "params") => "params",
            (not ("aws-lambda" or "nextjs-app-router"), "query") => "query",
            (not "aws-lambda", "url") => "url", (not "azure-functions", "cookies") => "cookies",
            (not "nextjs-app-router", "body") => "body", _ => null
        };
    }

    private void AddServerless(int n, string role, string observed, string flavor, JavaScriptRoute route, string? field, string? handler)
    {
        if (!ValidSite(n)) return;
        string canonical = flavor switch { "aws-lambda" => "aws-lambda.APIGatewayProxyEvent", "azure-functions" => "@azure/functions.HttpRequest",
            "vercel" => "@vercel/node.VercelRequest", "nextjs-app-router" => "next/server.NextRequest", _ => "next.NextApiRequest" };
        string family = field == null ? "serverless-http-entrypoint" : "serverless-request-source";
        Procedural(n, family, field == null ? "entrypoint" : "source", field == null ? "http_request_handling" : "http_request_data", new() { [role] = n },
            field == null ? ["CWE-306", "CWE-862"] : ["CWE-20"], ["http", "serverless", flavor, field == null ? "entrypoint" : "attacker-controlled"],
            "high", ServerlessEngine, new(canonical, observed, "alias", "high"));
        var key = (Label + "-" + family, n);
        var e = observations[key];
        if (field == null) e.Captures![role] = new(route.Path, e.Location);
        else e.Captures!["field"] = new(field, e.Location);
        if (handler != null) e.Captures!["handler"] = new(handler, e.Location);
        observations[key] = e with { Context = e.Context with { HttpRoutes = [route] } };
    }
}
