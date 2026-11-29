namespace Mehscan;

internal sealed partial class GoDocument
{
    private readonly Dictionary<(int Function, string Request), int> limitedBodies = [];

    private IEnumerable<(string Name, int Key, int Value)> Elements(int literal)
    {
        foreach (int element in Children(Field(literal, "body")))
        {
            int pair = Kind(element) == "literal_element" ? Children(element).FirstOrDefault(-1) : element;
            if (Kind(pair) != "keyed_element") continue;
            int key = Field(pair, "key"), value = Field(pair, "value");
            if (Kind(key) == "literal_element") key = Children(key).FirstOrDefault(-1);
            if (Kind(value) == "literal_element") value = Children(value).FirstOrDefault(-1);
            yield return (Text(key), key, value);
        }
    }

    private void CollectConfiguration()
    {
        foreach (int node in composites)
        {
            string? type = Type(node);
            if (type is not ("net/http.Cookie" or "net/http.Server" or "crypto/tls.Config" or "github.com/gorilla/sessions.Options")) continue;
            var fields = Elements(node).GroupBy(e => e.Name, StringComparer.Ordinal).Where(g => g.Count() == 1)
                .ToDictionary(g => g.Key, g => g.Single().Value, StringComparer.Ordinal);
            if (type == "crypto/tls.Config" && fields.TryGetValue("InsecureSkipVerify", out int skip))
                Catalog(node, "go-tls-insecure-skip-verify", Operands(("value", skip)));
            if (type == "net/http.Server" && (Duration(fields.GetValueOrDefault("ReadTimeout", -1)) ||
                Duration(fields.GetValueOrDefault("ReadHeaderTimeout", -1))) && Duration(fields.GetValueOrDefault("WriteTimeout", -1)))
                Synthetic(node, "go-http-server-timeout-control", "resource", "http_request_handling", Cwes("CWE-400"),
                    ["http", "server", "timeout", "control"], Operands(("server", node)), PolicyEngine);
            if (type != "net/http.Cookie" && type != "github.com/gorilla/sessions.Options") continue;
            bool found = false;
            bool secure = false, httpOnly = false;
            if (fields.TryGetValue("Secure", out int enabled))
            {
                secure = Text(enabled) == "true";
                found = true;
                if (type == "net/http.Cookie") Catalog(node, "go-cookie-secure-flag", Operands(("value", enabled)));
            }
            if (fields.TryGetValue("HttpOnly", out int inaccessible))
            {
                httpOnly = Text(inaccessible) == "true";
                found = true;
                if (type == "net/http.Cookie") Catalog(node, "go-cookie-httponly-flag", Operands(("value", inaccessible)));
            }
            if (!found && type != "net/http.Cookie") continue;
            bool protectedCookie = secure && httpOnly;
            Synthetic(node, protectedCookie ? "go-cookie-security-policy-control" : "go-cookie-security-policy-review", "security_configuration", "cookie_configuration",
                Cwes("CWE-614", "CWE-1004"), protectedCookie ? ["cookie", "security-policy", "control"] : ["cookie", "security-policy", "review"],
                Operands(("cookie", node)), PolicyEngine);
        }
        CollectRoutes();
    }

    private void CollectHttpPolicy(Call call, string? receiver)
    {
        switch (call.Canonical)
        {
            case "io.ReadAll" or "io/ioutil.ReadAll":
                if (!RequestBody(call.Arg(0))) break;
                BodySource(call.Node, call.Arg(0));
                int request = Field(Unwrap(call.Arg(0)), "operand");
                if (BodyBounded(call.Node, request))
                    Synthetic(call.Node, "go-request-body-size-limit-control", "validation", "http_request_handling", Cwes("CWE-400"),
                        ["http", "request-body", "size-limit", "control"], Operands(("body", call.Arg(0))), PolicyEngine);
                else
                    Synthetic(call.Node, "go-unbounded-request-body-read-review", "sensitive_operation", "http_request_handling", Cwes("CWE-400"),
                        ["http", "request-body", "unbounded", "review-origin:decision-critical"], Operands(("body", call.Arg(0))), PolicyEngine);
                break;
            case "net/http.MaxBytesReader":
                if (call.Arg(2) < 0 || !RequestBody(call.Arg(1))) break;
                var assigned = tree.Ancestors(call.Node).FirstOrDefault(i => Kind(i) == "assignment_statement", -1);
                if (assigned >= 0 && Children(Field(assigned, "left")).ToArray() is [var target] && RequestBody(target) &&
                    Text(target) == Text(call.Arg(1)) && Children(Field(assigned, "right")).ToArray() is [var value] && value == call.Node)
                    limitedBodies[(Function(call.Node), Name(target, "operand"))] = call.Node;
                break;
            case "google.golang.org/grpc.WithInsecure":
                Synthetic(call.Node, "go-grpc-insecure-transport", "security_configuration", "tls_configuration", Cwes("CWE-319"),
                    ["grpc", "transport", "insecure"], Operands(("option", call.Node)), GrpcEngine, "high");
                break;
            case "google.golang.org/grpc.NewServer":
                bool secure = call.Args.Any(n => Site(n).Canonical == "google.golang.org/grpc.Creds");
                Synthetic(call.Node, secure ? "go-grpc-server-transport-credentials-control" : "go-grpc-server-plaintext-transport-review",
                    secure ? "validation" : "resource", "tls_configuration", Cwes("CWE-319"),
                    secure ? ["grpc", "transport", "credentials", "control"] : ["grpc", "transport", "plaintext", "review"],
                    Operands(("server", call.Node)), GrpcEngine);
                break;
            case "github.com/gorilla/sessions.NewCookieStore":
                CollectCookieStore(call);
                break;
            case "net/http.Redirect":
                CollectRedirectContinuation(call);
                break;
            case "github.com/gorilla/csrf.Protect":
                if (call.Arg(0) >= 0)
                    Synthetic(call.Node, "go-project-csrf-middleware-control", "security_configuration", "http_request_handling", Cwes("CWE-352"),
                        ["csrf", "middleware", "control"], Operands(("policy", call.Node)));
                break;
            case "fmt.Sprintf":
                if (String(call.Arg(0)) is {} format) ConfigurationString(call.Arg(0), format);
                break;
            case "fmt.Fprintf":
                if (Type(call.Arg(0)) == "net/http.ResponseWriter" && String(call.Arg(1))?.Contains('<') == true && call.Arg(2) >= 0)
                {
                    var operands = Operands(("content", call.Arg(2)));
                    for (int i = 3; i < call.Args.Length; i++) operands.Add("content_" + (i - 2), call.Args[i]);
                    Synthetic(call.Node, "go-fprintf-http-html-output", "sink", "html_output", Cwes("CWE-79"),
                        ["html", "fmt", "response-writer", "review-origin:decision-critical"], operands, LdapEngine);
                }
                break;
        }
        if (call.Method == "Execute" && receiver is "text/template.Template" or "html/template.Template" &&
            Type(call.Arg(0)) == "net/http.ResponseWriter" && call.Arg(1) >= 0)
        {
            bool escaped = receiver == "html/template.Template";
            Synthetic(call.Node, escaped ? "go-html-template-contextual-encoding-control" : "go-text-template-html-output",
                escaped ? "sanitizer" : "sink", escaped ? "html_encoding" : "html_output", Cwes("CWE-79"),
                escaped ? ["html-template", "contextual-encoding", "control"] : ["text-template", "html", "review-origin:decision-critical"],
                Operands((escaped ? "value" : "content", call.Arg(1))), WebEngine);
        }
        if (receiver == "net/http.Server" && call.Method == "ListenAndServeTLS" && call.Arg(1) >= 0)
            Synthetic(call.Node, "go-http-server-tls-control", "resource", "tls_configuration", Cwes("CWE-319"),
                ["http", "server", "tls", "control"], Operands(("certificate", call.Arg(0)), ("key", call.Arg(1))), PolicyEngine);
        if (receiver == "net/http.Server" && call.Method == "ListenAndServe" &&
            tree.Ancestors(call.Node).Any(n => Kind(n) == "if_statement" && Subtree(Field(n, "consequence")).Any(i => Kind(i) == "call_expression" && Site(i).Method == "ListenAndServeTLS")))
            Synthetic(call.Node, "go-http-server-plaintext-fallback-review", "resource", "tls_configuration", Cwes("CWE-319"),
                ["http", "server", "plaintext-fallback"], [], PolicyEngine);
        if (call.Method is "Set" or "Add" && receiver == "net/http.Header" && Site(call.Receiver).Method == "Header" &&
            Type(Site(call.Receiver).Receiver) == "net/http.ResponseWriter" &&
            String(call.Arg(0))?.Equals("Access-Control-Allow-Origin", StringComparison.OrdinalIgnoreCase) == true && String(call.Arg(1)) == "*")
        {
            bool credentials = Subtree(Function(call.Node)).Any(n => Kind(n) == "call_expression" && Site(n) is { Method: "Set" } other &&
                Type(other.Receiver) == "net/http.Header" && Text(other.Receiver) == Text(call.Receiver) &&
                String(other.Arg(0))?.Equals("Access-Control-Allow-Credentials", StringComparison.OrdinalIgnoreCase) == true && String(other.Arg(1)) == "true");
            Synthetic(call.Node, credentials ? "go-credentialed-wildcard-cors" : "go-cors-wildcard-origin-review", "security_configuration",
                "http_request_handling", Cwes("CWE-942"), ["cors", "wildcard-origin"], Operands(("header", call.Arg(0)), ("value", call.Arg(1))), PolicyEngine);
        }
        if (call.Method == "Handler" && call.Arg(0) >= 0 && imports.Values.Contains("net/http/pprof") &&
            Site(call.Receiver) is { Method: "PathPrefix" } route && String(route.Arg(0))?.StartsWith("/debug/pprof/", StringComparison.Ordinal) == true)
        {
            int branch = tree.Ancestors(call.Node).FirstOrDefault(n => Kind(n) == "if_statement", -1);
            Synthetic(call.Node, "go-debug-pprof-route-review", "sensitive_operation", "http_request_handling", Cwes("CWE-489"),
                ["debug", "pprof", "review-origin:decision-critical"], Operands(("route", route.Arg(0)), ("condition", Field(branch, "condition"))), PolicyEngine);
        }
        if (call.Method == "ParseUnverified" && call.Arg(0) >= 0 && JwtParser(call.Receiver))
            Synthetic(call.Node, "go-jwt-parse-unverified-review", "sensitive_operation", "authentication", Cwes("CWE-347"),
                ["jwt", "verification", "review-origin:decision-critical"], Operands(("token", call.Arg(0))), PolicyEngine);
        if (call.Method == "Get" && receiver == "net/url.Values" && RequestChain(call.Receiver) && CredentialKey(call.Arg(0)))
            AddQueryCredential(call.Node);
        if (call.Method == "Save" && receiver == "github.com/gorilla/sessions.Session")
            CollectSessionEstablishment(call);
    }

    private void CollectRedirectContinuation(Call call)
    {
        if (Type(call.Arg(1)) != "net/http.Request") return;
        int branch = tree.Ancestors(call.Node).FirstOrDefault(n => Kind(n) == "if_statement", -1);
        int condition = Unwrap(Field(branch, "condition")), body = Field(branch, "consequence");
        if (!Contains(body, call.Node) || Kind(LastStatement(body)) == "return_statement" ||
            Kind(condition) != "binary_expression" || Name(condition, "operator") != "==") return;
        int checkedValue = Field(condition, "left");
        if (Text(Field(condition, "right")) != "nil" || Lookup(checkedValue) == null) return;
        int owner = Function(branch);
        if (owner < 0) return;
        int use = Enumerable.Range(tree[branch].Next, tree[owner].Next - tree[branch].Next)
            .FirstOrDefault(n => Kind(n) == "selector_expression" && SameValue(checkedValue, Field(n, "operand")), -1);
        if (use < 0) return;
        Synthetic(branch, "go-auth-redirect-without-return-review", "sensitive_operation", "http_request_handling", Cwes("CWE-698"),
            ["http", "redirect", "continuation", "review-origin:decision-critical"],
            Operands(("condition", condition), ("continued_value", use)), WebEngine);
    }

    private void CollectSessionEstablishment(Call call)
    {
        int owner = Function(call.Node);
        if (!observations.Values.Any(o => o.Item.RuleId == "go-auth-redirect-without-return-review" && Function(o.Node) == owner)) return;
        foreach (int n in Subtree(owner))
        {
            if (n >= call.Node) break;
            if (Kind(n) != "assignment_statement" || Children(Field(n, "left")).ToArray() is not [var target] ||
                Children(Field(n, "right")).ToArray() is not [var value] || Text(value) != "true" ||
                Kind(target) != "index_expression" || String(Field(target, "index")) != "authenticated") continue;
            int values = Field(target, "operand");
            if (Name(values, "field") != "Values" || !SameValue(Field(values, "operand"), call.Receiver)) continue;
            Synthetic(call.Node, "go-passwordless-session-establishment-review", "sensitive_operation", "authentication", Cwes("CWE-287"),
                ["session", "authentication", "review-origin:decision-critical"], Operands(("session", call.Receiver)), WebEngine);
            return;
        }
    }

    private bool RequestBody(int n) => Kind(Unwrap(n)) == "selector_expression" && Name(Unwrap(n), "field") == "Body" &&
        Type(Field(Unwrap(n), "operand")) == "net/http.Request";

    private bool BodyBounded(int read, int request)
    {
        if (!limitedBodies.TryGetValue((Function(read), Text(request)), out int limit) || !Contains(Scope(limit), read) ||
            !SameValue(request, Field(Unwrap(Site(limit).Arg(1)), "operand"))) return false;
        for (int n = tree[limit].Next; n < read; n++)
            if (Kind(n) == "assignment_statement" && Children(Field(n, "left")).Any(lhs => RequestBody(lhs) &&
                SameValue(request, Field(Unwrap(lhs), "operand")))) return false;
        return true;
    }

    private bool Duration(int n)
    {
        n = OriginValue(n);
        if (Integer(n) is > 0) return true;
        if (Kind(n) != "binary_expression" || Name(n, "operator") != "*") return false;
        int left = Field(n, "left"), right = Field(n, "right");
        return Integer(left) is > 0 && Kind(right) == "selector_expression" && Imported(Field(right, "operand")) == "time" &&
            Name(right, "field") is "Nanosecond" or "Microsecond" or "Millisecond" or "Second" or "Minute" or "Hour";
    }

    private void BodySource(int n, int body) => Synthetic(n, "go-net-http-request-body", "source", "http_request_data", Cwes("CWE-20"),
        ["http", "request", "body"], Operands(("body", body)), PolicyEngine, "high");

    private bool CredentialKey(int arg) => String(arg)?.ToLowerInvariant() is "token" or "access_token" or "id_token" or "api_key";

    private void AddQueryCredential(int n) => Synthetic(n, "go-query-string-credential", "source", "credential_material", Cwes("CWE-598"),
        ["credential", "query-string"], Operands(("credential", n)), PolicyEngine);

    private bool JwtParser(int receiver)
    {
        int n = OriginValue(receiver);
        var use = Site(n);
        if (use.Method == "new" && use.Receiver < 0 && Lookup(use.Function) == null) n = use.Arg(0);
        if (Kind(n) == "composite_literal") n = Field(n, "type");
        string? module = Kind(n) switch
        {
            "qualified_type" when Name(n, "name") == "Parser" => Imported(Field(n, "package")),
            "selector_expression" when Name(n, "field") == "Parser" => Imported(Field(n, "operand")),
            _ => null
        };
        return module == "github.com/dgrijalva/jwt-go" || Family(module, "github.com/golang-jwt/jwt") ||
            Family(Type(receiver), "github.com/golang-jwt/jwt") || Family(Type(receiver), "github.com/dgrijalva/jwt-go");
    }

    private void ConfigurationString(int value, string format)
    {
        if (format.Split([' ', '\t', '\r', '\n', '?', '&', ';'], StringSplitOptions.RemoveEmptyEntries).Contains("sslmode=disable", StringComparer.OrdinalIgnoreCase))
            Synthetic(value, "go-postgres-sslmode-disabled-review", "security_configuration", "tls_configuration", Cwes("CWE-319"),
                ["postgres", "connection", "tls-disabled"], Operands(("connection", value)), PolicyEngine);
        if (format.StartsWith("mongodb://", StringComparison.OrdinalIgnoreCase) &&
            !format.Contains("tls=true", StringComparison.OrdinalIgnoreCase) && !format.Contains("ssl=true", StringComparison.OrdinalIgnoreCase))
            Synthetic(value, "go-mongodb-plaintext-uri-review", "resource", "tls_configuration", Cwes("CWE-319"),
                ["mongodb", "connection", "tls-review"], Operands(("connection", value)), PolicyEngine);
    }

    private void CollectCookieStore(Call call)
    {
        if (call.Arg(0) < 0) return;
        int key = OriginValue(call.Arg(0));
        if (call.Args.Length == 1)
            Synthetic(call.Node, "go-cookie-store-signing-only-review", "resource", "cookie_configuration", Cwes("CWE-311"),
                ["cookie", "session", "signing-only"], Operands(("key_material", call.Arg(0))), WebEngine);
        if (Kind(key) == "type_conversion_expression" && Name(key, "type") == "[]byte")
            key = OriginValue(Field(key, "operand"));
        if (String(key) is { Length: >= 16 })
            Synthetic(call.Node, "go-cookie-store-hardcoded-key", "security_configuration", "cookie_configuration", Cwes("CWE-321"),
                ["cookie", "session", "hardcoded-key"], Operands(("key_material", call.Arg(0))), WebEngine, "high");
        int bound = tree.Ancestors(call.Node).FirstOrDefault(n => Kind(n) is "var_spec" or "short_var_declaration", -1);
        string name = Kind(bound) == "var_spec" ? Name(bound, "name") : Text(Children(Field(bound, "left")).FirstOrDefault(-1));
        bool configured = name.Length != 0 && Subtree(0).Any(n => Kind(n) == "selector_expression" && Text(Field(n, "operand")) == name &&
            Name(n, "field") == "Options" && tree.Ancestors(n).Any(p => Kind(p) == "assignment_statement" && Contains(Field(p, "left"), n)));
        if (!configured)
            Synthetic(call.Node, "go-cookie-store-default-options-review", "resource", "cookie_configuration", Cwes("CWE-614"),
                ["cookie", "session", "default-options"], Operands(("store", call.Node)), WebEngine);
    }

    private void CollectRoutes()
    {
        if (!imports.Values.Contains("github.com/gorilla/mux")) return;
        var routes = calls.Select(Site).Where(call => call.Method is "Handle" or "HandleFunc" &&
            Type(call.Receiver) == "github.com/gorilla/mux.Router" && call.Arg(1) >= 0).ToArray();
        foreach (var route in routes)
        {
            var group = routes.Where(other => Function(other.Node) == Function(route.Node) && SameValue(route.Receiver, other.Receiver)).ToArray();
            var handler = Site(route.Arg(1));
            if (handler.Method == "Handler" && group.FirstOrDefault(r => Site(r.Arg(1)).Method == "Handler").Node == route.Node &&
                group.Any(r => Site(r.Arg(1)).Method != "Handler"))
                Synthetic(route.Node, "go-route-security-middleware-coverage-review", "resource", "http_request_handling", Cwes("CWE-693"),
                    ["http", "router", "middleware-coverage"], Operands(("protected_routes", route.Arg(0))), WebEngine);
            if (handler.Canonical != "net/http.HandlerFunc" || handler.Arg(0) < 0) continue;
            string name = Text(handler.Arg(0));
            int outer = tree.Ancestors(route.Node).FirstOrDefault(n => Kind(n) == "call_expression", -1);
            if (Site(outer) is { Method: "Methods" } methods && String(methods.Arg(0)) == "GET" &&
                (name.StartsWith("add", StringComparison.OrdinalIgnoreCase) || name.StartsWith("delete", StringComparison.OrdinalIgnoreCase) || name.StartsWith("update", StringComparison.OrdinalIgnoreCase)))
                Synthetic(outer, "go-state-changing-get-route-review", "resource", "http_request_handling", Cwes("CWE-352"),
                    ["http", "get", "state-change"], Operands(("route", route.Arg(0)), ("handler", handler.Arg(0))), WebEngine);
        }
    }
}
