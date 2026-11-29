namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string WebEngine = "mehscan java-spring-web-policy 1";
    private const string SecurityEngine = "mehscan java-spring-security-policy 1";
    private const string HttpSecurityType = "org.springframework.security.config.annotation.web.builders.HttpSecurity";
    private const string CorsType = "org.springframework.web.cors.CorsConfiguration";
    private static readonly string[] ForwardedHeaders = ["forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "x-forwarded-port"];
    private static readonly string[] LoggerTypes = ["org.slf4j.Logger", "org.apache.logging.log4j.Logger", "java.util.logging.Logger", "org.apache.commons.logging.Log"];

    private bool IsSecurityScope(int n)
    {
        int method = Method(n);
        return method >= 0 && Parameters(method).Any(p => TypeMatches(FieldText(p, "type"), HttpSecurityType));
    }

    private bool HttpSecurityBuilder(int receiver) => HttpSecurityBuilderRoot(receiver) >= 0;

    private int HttpSecurityBuilderRoot(int receiver)
    {
        for (int depth = 0; depth < 12; depth++)
        {
            if (Instance(receiver, HttpSecurityType)) return receiver;
            string operation = Operation(receiver);
            if (operation is not ("authorizeHttpRequests" or "authorizeRequests" or "csrf" or "cors" or "sessionManagement" or "securityMatcher" or
                "securityMatchers" or "httpBasic" or "formLogin" or "exceptionHandling" or "requestCache" or "logout" or "headers" or
                "oauth2Login" or "oauth2ResourceServer" or "oauth2Client")) return -1;
            if (operation == "securityMatcher" ? Args(receiver).Length == 0 : Args(receiver).Length != 1) return -1;
            receiver = Receiver(receiver);
        }
        return -1;
    }

    private void CollectWebPolicy()
    {
        foreach (int n in operations)
        {
            if (Kind(n) != "method_invocation" || !Valid(n)) continue;
            int receiver = Receiver(n);
            string method = Operation(n);
            switch (method)
            {
                case "setSecure" or "setHttpOnly" when ServletReceiver(receiver, "Cookie"):
                    CookieFlag(n, method);
                    break;
                case "setAttribute" when ServletReceiver(receiver, "Cookie") && Args(n) is [int key, int value] &&
                    Literal(key).Value is StringLiteral { Value: "SameSite" }:
                    WebPolicy(n, "cookie-same-site-policy", "security_configuration", "cookie_configuration", new() { ["same_site"] = value }, [],
                        ["cookie", "same-site"]);
                    break;
                case "getHeader" when ServletReceiver(receiver, "HttpServletRequest") && Args(n) is [int header] &&
                    Literal(header).Value is StringLiteral name && ForwardedHeaders.Contains(name.Value.ToLowerInvariant()):
                    WebPolicy(n, "forwarded-header-trust-review", "security_configuration", "http_request_handling", new() { ["header"] = header }, [],
                        ["http", "forwarded-header", "verify-trusted-proxy", "deployment-or-application-fix"]);
                    break;
                case "setHeader" or "addHeader" when ServletReceiver(receiver, "HttpServletResponse") && Args(n) is [int key, int headerValue]:
                    WebPolicy(n, "servlet-raw-response-header", "sink", "http_header_output", new() { ["header_name"] = key, ["header_value"] = headerValue }, [],
                        ["servlet", "http-header", "raw-header-value"]);
                    break;
                case "setAllowCredentials" when Instance(receiver, CorsType) && Args(n) is [int allow] && Literal(allow).Value is BooleanLiteral { Value: true }:
                    CorsPolicy(n, receiver);
                    break;
                case "trace" or "debug" or "info" or "warn" or "error" or "log" when InstanceAny(receiver, LoggerTypes) || LombokLogger(receiver):
                    LoggingPolicy(n);
                    break;
                case "requestMatchers" or "antMatchers" or "mvcMatchers" or "anyRequest":
                    int owner = SecurityDslOwner(n, "authorizeHttpRequests", "authorizeRequests");
                    if (owner >= 0) RoutePolicy(n, owner);
                    break;
                case "csrf" or "cors" or "sessionCreationPolicy" or "none" or "migrateSession" or "changeSessionId" or "newSession" when IsSecurityScope(n):
                    SecurityPolicy(n, receiver, method);
                    break;
            }
        }
    }

    private void CookieFlag(int n, string method)
    {
        if (Args(n) is not [int value] || Literal(value).Value is not BooleanLiteral flag) return;
        bool secure = method == "setSecure";
        string attribute = secure ? "secure" : "http-only";
        WebPolicy(n, flag.Value ? "cookie-" + attribute + "-control" : "cookie-missing-" + attribute, "security_configuration",
            "cookie_configuration", new() { [secure ? "secure" : "http_only"] = value }, [secure ? "CWE-614" : "CWE-1004"],
            ["cookie", flag.Value ? attribute : "missing-" + attribute]);
    }

    private void CorsPolicy(int n, int receiver)
    {
        int origins = operations.TakeWhile(i => i < n).LastOrDefault(i => Method(i) == Method(n) &&
            Operation(i) is ("setAllowedOrigins" or "setAllowedOriginPatterns" or "addAllowedOrigin" or "addAllowedOriginPattern") && SameValue(Receiver(i), receiver), -1);
        if (origins < 0) return;
        int[] values = Args(origins);
        bool wildcard = values.Any(value => Literal(value).Value is StringLiteral { Value: "*" } ||
            Operation(value) is ("of" or "asList" or "singletonList") &&
            (StaticCall(value, "java.util.List") || StaticCall(value, "java.util.Arrays") || StaticCall(value, "java.util.Collections")) &&
            Args(value).Any(a => Literal(a).Value is StringLiteral { Value: "*" }));
        WebPolicy(n, wildcard ? "spring-credentialed-wildcard-cors" : "spring-credentialed-cors-review", "security_configuration", "http_request_handling",
            new() { ["origins"] = origins, ["credentials"] = n }, ["CWE-942"], ["cors", "spring", "credentials", wildcard ? "wildcard-origin" : "review-origin-allowlist"]);
    }

    private void LoggingPolicy(int n)
    {
        int[] args = Args(n);
        if (args.Length == 0) return;
        int message = args[0];
        if (!FixedLogOperand(message))
            WebPolicy(n, "rendered-log-message", "sink", "logging", new() { ["message"] = message }, ["CWE-117"], ["logging", "rendered-message", "application-fix"]);
        string[] sensitive = ["password", "secret", "token", "apikey", "credential", "authorization"];
        if (args.Skip(1).Any(arg => sensitive.Any(word => Text(arg).Contains(word, StringComparison.OrdinalIgnoreCase)) && !FixedLogOperand(arg)))
            WebPolicy(n, "sensitive-value-logging-review", "security_configuration", "logging", new() { ["message"] = message },
                ["CWE-532"], ["logging", "sensitive-value", "review-data-classification"]);
    }

    private bool FixedLogOperand(int n, int depth = 0)
    {
        if (depth >= 8) return false;
        n = Unwrap(n);
        if (Literal(n).State == "known") return true;
        return Kind(n) switch
        {
            "string_literal" => true,
            "binary_expression" when FieldText(n, "operator") == "+" =>
                FixedLogOperand(Field(n, "left"), depth + 1) && FixedLogOperand(Field(n, "right"), depth + 1),
            "ternary_expression" => FixedLogOperand(Field(n, "consequence"), depth + 1) && FixedLogOperand(Field(n, "alternative"), depth + 1),
            "identifier" or "field_access" when Lookup(n) is { Value: >= 0 } binding &&
                (binding.IsField ? HasModifier(tree[tree[binding.Name].Parent].Parent, "final") && !writes.ContainsKey(binding.Name) : Stable(binding, n)) =>
                FixedLogOperand(binding.Value, depth + 1),
            _ => false
        };
    }

    private bool LombokLogger(int receiver)
    {
        if (Text(receiver) is not ("log" or "this.log") || Lookup(receiver) != null) return false;
        int owner = Ancestor(receiver, kind => TypeDeclaration(kind) || kind == "object_creation_expression");
        return TypeDeclaration(Kind(owner)) && Annotations(owner).Any(annotation =>
            AnnotationIs(annotation, "lombok.extern.slf4j.Slf4j") || AnnotationIs(annotation, "lombok.extern.log4j.Log4j2"));
    }

    private void RoutePolicy(int n, int owner)
    {
        int[] routes = Args(n);
        int routeNode = routes.FirstOrDefault(arg => Literal(arg).Value is StringLiteral, -1);
        string? route = Operation(n) == "anyRequest" ? "*" : (Literal(routeNode).Value as StringLiteral)?.Value;
        if (route == null) return;
        foreach (int current in ChainAfter(n))
        {
            string? policy = Operation(current) switch
            {
                "permitAll" => "permit_all", "authenticated" => "authenticated", "denyAll" => "deny_all",
                "hasRole" or "hasAuthority" when Args(current) is [int role] => Operation(current) + ":" + Text(role),
                _ => null
            };
            if (policy == null) continue;
            var operands = new Dictionary<string, int> { ["route"] = routeNode >= 0 ? routeNode : n };
            bool broad = false;
            if (policy == "permit_all" && route is "*" or "/**" && (routes.Length == 0 || routes.All(arg => Literal(arg).Value is StringLiteral)))
            {
                int root = HttpSecurityBuilderRoot(Receiver(owner));
                int matcher = OperationsInMethod(Method(owner)).FirstOrDefault(call => Operation(call) is "securityMatcher" or "securityMatchers" &&
                    SameValue(HttpSecurityBuilderRoot(Receiver(call)), root) &&
                    (Operation(call) != "securityMatcher" || !Args(call).Any(arg => Literal(arg).Value is StringLiteral { Value: "/**" })), -1);
                if (matcher >= 0) operands["chain_matcher"] = matcher;
                broad = matcher < 0;
            }
            var item = Add(n, broad ? "java-spring-security-broad-permit-all" : "java-spring-security-route-policy",
                broad ? "security_configuration" : "resource", "authorization", operands, ["CWE-862"],
                ["spring-security", "route-policy", "access:" + policy, "route:" + route], "high", SecurityEngine, evaluate: false);
            if (item != null)
            {
                item.Captures!["route"] = new(route, Location(routeNode >= 0 ? routeNode : n));
                item.Captures["policy"] = new(policy, Location(current));
            }
            break;
        }
    }

    private int SecurityDslOwner(int n, params ReadOnlySpan<string> entrypoints)
    {
        int receiver = Receiver(n);
        for (int depth = 0; depth < 12 && Kind(receiver) == "method_invocation"; depth++, receiver = Receiver(receiver))
            if (entrypoints.Contains(Operation(receiver)) && HttpSecurityBuilder(Receiver(receiver))) return receiver;
        int lambda = Ancestor(n, kind => kind == "lambda_expression");
        if (lambda < 0 || Kind(receiver) != "identifier") return -1;
        int arguments = tree[lambda].Parent;
        int call = tree[arguments].Parent;
        int formal = Field(lambda, "parameters");
        int parameter = Kind(formal) == "identifier" ? formal : Named(formal).FirstOrDefault(-1);
        string first = Kind(parameter) == "identifier" ? Text(parameter) : FieldText(parameter, "name");
        return Field(call, "arguments") == arguments && entrypoints.Contains(Operation(call)) && HttpSecurityBuilder(Receiver(call)) &&
            first.Length > 0 && Text(receiver) == first ? call : -1;
    }

    private void SecurityPolicy(int n, int receiver, string method)
    {
        if (method is "csrf" or "cors")
        {
            if (!HttpSecurityBuilder(receiver)) return;
            int parent = tree[n].Parent;
            bool disabled = Operation(parent) == "disable" && Receiver(parent) == n ||
                Args(n).Any(arg => Kind(arg) is "method_reference" or "lambda_expression" &&
                    Named(arg).Any(c => Text(c) == "disable" || Operation(c) == "disable"));
            if (method == "csrf")
                WebPolicy(disabled && Operation(parent) == "disable" ? parent : n, disabled ? "spring-csrf-disabled-review" : "spring-csrf-configured-control",
                    "security_configuration", "authorization", [], ["CWE-352"], disabled ?
                    ["spring-security", "csrf", "disabled", "verify-cookie-authentication", "review-not-automatic-fix"] :
                    ["spring-security", "csrf", "configured", "control"]);
            else
                WebPolicy(n, "spring-cors-defaults-review", "security_configuration", "http_request_handling", [], ["CWE-942"],
                    ["spring-security", "cors", "configuration-source-review", "review-effective-origins"]);
        }
        else if (method == "sessionCreationPolicy" && Args(n) is [int policy] && SecurityDslOwner(n, "sessionManagement") >= 0)
        {
            bool stateless = IsConstant(policy, "org.springframework.security.config.http.SessionCreationPolicy", "STATELESS");
            WebPolicy(n, stateless ? "spring-stateless-session-control" : "spring-session-creation-review", "security_configuration", "authentication", new() { ["policy"] = policy },
                ["CWE-384"], ["spring-security", "session", stateless ? "stateless" : "stateful-review"]);
        }
        else if (Operation(receiver) == "sessionFixation" && SecurityDslOwner(n, "sessionManagement") >= 0)
        {
            bool disabled = method == "none";
            WebPolicy(n, disabled ? "spring-session-fixation-disabled" : "spring-session-fixation-control", "security_configuration", "authentication", [],
                ["CWE-384"], ["spring-security", "session-fixation", disabled ? "disabled" : "rotation-control"]);
        }
    }

    private void WebPolicy(int n, string rule, string kind, string capability, Dictionary<string, int> operands, string[] cwes, string[] tags) =>
        Add(n, "java-" + rule, kind, capability, operands, cwes, tags, "high", WebEngine);
}
