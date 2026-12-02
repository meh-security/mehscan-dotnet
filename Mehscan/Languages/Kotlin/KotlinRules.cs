namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private const string Spring = "org.springframework.web.bind.annotation.";
    private const string KtorCall = "io.ktor.server.application.ApplicationCall";
    private const string WebFluxRequest = "org.springframework.web.reactive.function.server.ServerRequest";
    private const string WebClient = "org.springframework.web.reactive.function.client.WebClient";
    private const string Jwt = "com.auth0.jwt.JWT";

    private bool Annotation(int node, string canonical)
    {
        int wrapped = Child(node, "constructor_invocation");
        return Exact(Text(Child(wrapped < 0 ? node : wrapped, "user_type")), canonical, node);
    }

    private bool HasAnnotation(int node, string group, params string[] names) =>
        Named(node).Where(n => Kind(n) is "modifiers" or "parameter_modifiers")
            .SelectMany(Named).Concat(Named(node).Where(n => Kind(n) == "annotation"))
            .Any(n => Kind(n) == "annotation" && names.Any(name => Annotation(n, group + name)));

    private bool KtorReceiver(int receiver)
    {
        if (Is(receiver, KtorCall)) return true;
        if (Kind(receiver) != "simple_identifier" || Text(receiver) != "call" || Lookup(receiver) != null) return false;
        bool route = false;
        foreach (int owner in tree.Ancestors(receiver))
        {
            if (Kind(owner) == "lambda_literal")
            {
                int callNode = tree.Ancestors(owner).TakeWhile(n => !IsCallable(n)).FirstOrDefault(n => Kind(n) == "call_expression", -1);
                if (ReadCall(callNode) is not { Receiver: < 0 } call) return false;
                string method = CanonicalShort(call.Method);
                if (method is not ("routing" or "route" or "get" or "post" or "put" or "delete" or "patch" or "head" or "options") ||
                    !Exact(call.Method, "io.ktor.server.routing." + method, callNode)) return false;
                route |= method is not ("routing" or "route");
                continue;
            }
            if (Kind(owner) == "function_declaration")
            {
                string type = Text(ExtensionReceiver(owner));
                return route && (Exact(type, "io.ktor.server.application.Application", owner, type: true) ||
                    Exact(type, "io.ktor.server.routing.Route", owner, type: true));
            }
        }
        return false;
    }

    private string CanonicalShort(string name) => imports.TryGetValue(name, out string? canonical) && canonical != null ? Short(canonical) : name;

    private bool OwnsCall(int node, int receiver, string method, string type) =>
        Is(receiver, type) || receiver >= 0 && InheritedMethod(node, receiver, method, type);

    private bool AcceptTypedCall(int node, TypedCall model, Dictionary<string, int> operands) =>
        ReadCall(node) is { Receiver: >= 0, NamedArguments: false } call &&
        model.RejectKnownNonString.All(role => operands.TryGetValue(role.Key, out int operand) &&
            (!role.Value || !KnownNonString(operand))) &&
        OwnsCall(node, call.Receiver, call.Method, model.Receiver);

    private bool Accept(int node, string rule, Dictionary<string, int> operands)
    {
        if (rule == "kotlin-method-authorization")
            return Annotation(node, "org.springframework.security.access.prepost.PreAuthorize") ||
                Annotation(node, "org.springframework.security.access.annotation.Secured");

        var call = ReadCall(node);
        int receiver = call?.Receiver ?? Receiver(node);
        string method = call?.Method ?? Member(node);
        int[] args = call?.Arguments ?? [];
        bool Owned(string type) => OwnsCall(node, receiver, method, type);
        bool Any(params string[] types) => types.Any(Owned);
        bool Owner(string type) => Static(receiver, type, node);
        bool Servlet(string type) => Any("javax.servlet.http." + type, "jakarta.servlet.http." + type) ||
            type is ("HttpServletRequest" or "HttpServletResponse") && receiver >= 0 &&
            (InheritedMethod(node, receiver, method, "javax.servlet.http." + type + "Wrapper") ||
             InheritedMethod(node, receiver, method, "jakarta.servlet.http." + type + "Wrapper"));
        bool Extension(string type) => Exact(method, type + "." + CanonicalShort(method), node);
        bool SqlText() => args.Length > 0 && !KnownNonString(args[0]);

        if (rule is "kotlin-ktor-query-source" or "kotlin-ktor-path-source")
        {
            int container = Named(node).FirstOrDefault(-1);
            int owner = Receiver(container);
            if (rule == "kotlin-ktor-query-source") owner = Receiver(owner);
            return KtorReceiver(owner);
        }
        if (rule is "kotlin-cookie-secure-flag" or "kotlin-cookie-httponly-flag")
        {
            if (Kind(node) == "assignment") receiver = Receiver(Named(node).FirstOrDefault(-1));
            return Servlet("Cookie");
        }
        if (call == null)
            return rule switch
            {
                "kotlin-url-connection-consumer" => Any("java.net.URLConnection", "java.net.HttpURLConnection", "javax.net.ssl.HttpsURLConnection"),
                "kotlin-upload-filename" or "kotlin-upload-content" => Servlet("Part") || Owned("org.springframework.web.multipart.MultipartFile"),
                _ => false
            };
        if (call.Value.NamedArguments && !rule.StartsWith("kotlin-ktor-", StringComparison.Ordinal) &&
            rule is not ("kotlin-file-read" or "kotlin-file-write" or "kotlin-exposed-sql-exec" or "kotlin-webclient-uri")) return false;

        return rule switch
        {
            "kotlin-runtime-exec" => Owned("java.lang.Runtime"),
            "kotlin-process-builder" => Owned("java.lang.ProcessBuilder"),
            "kotlin-files-read" or "kotlin-files-write" => Owner("java.nio.file.Files"),
            "kotlin-message-digest" => Owner("java.security.MessageDigest"),
            "kotlin-uri-parsing" => Owner("java.net.URI"),
            "kotlin-url-read" or "kotlin-url-connection" => args.Length == 0 && Owned("java.net.URL"),
            "kotlin-url-connection-consumer" => Any("java.net.URLConnection", "java.net.HttpURLConnection", "javax.net.ssl.HttpsURLConnection"),
            "kotlin-persistence-query" => SqlText() && Any("javax.persistence.EntityManager", "jakarta.persistence.EntityManager"),
            "kotlin-jdbc-template-query" => SqlText() && Any("org.springframework.jdbc.core.JdbcTemplate", "org.springframework.jdbc.core.JdbcOperations",
                "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate", "org.springframework.jdbc.core.namedparam.NamedParameterJdbcOperations"),
            "kotlin-exposed-sql-exec" => SqlText() && (Owned("org.jetbrains.exposed.v1.jdbc.JdbcTransaction") ||
                receiver < 0 && InExposedTransaction(node)),
            "kotlin-file-read" or "kotlin-file-write" => Owned("java.io.File"),
            "kotlin-object-deserialization" => Owned("java.io.ObjectInputStream"),
            "kotlin-jackson-deserialization" => Any("com.fasterxml.jackson.databind.ObjectMapper", "tools.jackson.databind.ObjectMapper"),
            "kotlin-xml-parse" => Any("javax.xml.parsers.DocumentBuilder", "javax.xml.parsers.SAXParser"),
            "kotlin-xml-configuration" => Any("javax.xml.parsers.DocumentBuilderFactory", "javax.xml.parsers.SAXParserFactory"),
            "kotlin-tls-hostname-verifier" => Owned("javax.net.ssl.HttpsURLConnection"),
            "kotlin-tls-trust-context" => args.Length == 3 && Owned("javax.net.ssl.SSLContext"),
            "kotlin-tls-default-policy" => method == "setDefault" ? Owner("javax.net.ssl.SSLContext") : Owner("javax.net.ssl.HttpsURLConnection"),
            "kotlin-servlet-redirect" => Servlet("HttpServletResponse"),
            "kotlin-ktor-body-source" => Extension("io.ktor.server.request") && KtorArguments(node, []) && KtorReceiver(receiver),
            "kotlin-ktor-redirect" => Extension("io.ktor.server.response") && KtorArguments(node, ["url", "permanent"]) && KtorReceiver(receiver),
            "kotlin-ktor-html-output" => Extension("io.ktor.server.response") && KtorArguments(node, [method == "respondBytes" ? "bytes" : "text", "contentType"]) && KtorReceiver(receiver) &&
                operands.TryGetValue("type", out int type) && IsKtorHtml(type),
            "kotlin-ktor-client-request" => Extension("io.ktor.client.request") && KtorArguments(node, ["urlString", "block"]) && Owned("io.ktor.client.HttpClient"),
            "kotlin-http-client-request" => Owned("java.net.http.HttpClient"),
            "kotlin-okhttp-request" => Owned("okhttp3.OkHttpClient"),
            "kotlin-okhttp-dispatch" => Owned("okhttp3.Call"),
            "kotlin-html-encoding" => args.Length == 1 && Owner("org.owasp.encoder.Encode"),
            "kotlin-auth0-jwt-decode" => args.Length == 1 && !KnownNonString(args[0]) && (Owner(Jwt) || Owned(Jwt)),
            "kotlin-auth0-jwt-verify" => Any("com.auth0.jwt.JWTVerifier", "com.auth0.jwt.interfaces.JWTVerifier"),
            "kotlin-auth0-jwt-token-generation" => Owned("com.auth0.jwt.JWTCreator.Builder"),
            "kotlin-upload-part" => Servlet("HttpServletRequest") || Owned("org.springframework.web.multipart.MultipartHttpServletRequest"),
            "kotlin-upload-filename" or "kotlin-upload-content" => Servlet("Part") || Owned("org.springframework.web.multipart.MultipartFile"),
            "kotlin-script-eval" => Owned("javax.script.ScriptEngine"),
            "kotlin-webclient-uri" => (args.Length == 0 ? TrailingLambda(node) >= 0 :
                Kind(args[0]) is not ("integer_literal" or "real_literal" or "boolean_literal" or "character_literal" or "null_literal")) &&
                !IsExplicitCast(receiver) && Any(WebClient + ".RequestHeadersUriSpec", WebClient + ".RequestBodyUriSpec", WebClient + ".UriSpec"),
            "kotlin-webflux-query-source" or "kotlin-webflux-path-source" or "kotlin-webflux-text-body-source" => Owned(WebFluxRequest),
            "kotlin-extended-sql-query" => SqlText() && Any("org.hibernate.Session", "javax.jdo.Query", "io.vertx.sqlclient.SqlConnection",
                "io.vertx.sqlclient.Pool", "io.vertx.ext.sql.SQLConnection"),
            "kotlin-extended-nosql-query" => Any("com.mongodb.client.MongoCollection", "org.springframework.data.mongodb.core.MongoOperations",
                "org.springframework.data.mongodb.core.MongoTemplate"),
            "kotlin-extended-nosql-json" => new[] { "org.bson.Document", "com.mongodb.BasicDBObject", "org.springframework.data.mongodb.core.query.BasicQuery" }
                .Any(owner => receiver >= 0 ? Owner(owner) : Exact(method, owner, node)),
            "kotlin-extended-ldap-query" => Any("javax.naming.directory.DirContext", "javax.naming.directory.InitialDirContext",
                "javax.naming.ldap.LdapContext", "javax.naming.ldap.InitialLdapContext"),
            "kotlin-extended-dynamic-expression" => method switch
            {
                "evaluate" or "parse" => Owned("groovy.lang.GroovyShell"),
                "parseClass" => Owned("groovy.lang.GroovyClassLoader"),
                "parseExpression" => Any("org.springframework.expression.ExpressionParser", "org.springframework.expression.spel.standard.SpelExpressionParser"),
                "createValueExpression" or "createMethodExpression" => Any("jakarta.el.ExpressionFactory", "javax.el.ExpressionFactory"),
                _ => false
            },
            _ => false
        };
    }

    private bool IsExplicitCast(int n)
    {
        while (Kind(n) == "parenthesized_expression") n = Named(n).FirstOrDefault(-1);
        return Kind(n) is "as_expression" or "type_cast_expression";
    }

    private bool IsKtorHtml(int type, int depth = 0)
    {
        if (depth >= 8 || type < 0) return false;
        if (Kind(type) == "value_argument") type = Named(type).LastOrDefault(-1);
        if (Exact(Text(type), "io.ktor.http.ContentType.Text.Html", type)) return true;
        return ReadCall(type) is { Method: "withCharset", Receiver: >= 0 } call &&
            Exact(call.Method, "io.ktor.http.withCharset", type) && IsKtorHtml(call.Receiver, depth + 1);
    }

    private bool InExposedTransaction(int node)
    {
        int lambda = Callable(node);
        if (Kind(lambda) != "lambda_literal" || Lookup(Named(node).FirstOrDefault(-1)) != null) return false;
        int enclosing = tree.Ancestors(lambda).TakeWhile(n => !IsCallable(n)).FirstOrDefault(n => Kind(n) == "call_expression", -1);
        if (ReadCall(enclosing) is not { Receiver: < 0 } call) return false;
        return Exact(call.Method, "org.jetbrains.exposed.v1.jdbc.transactions.transaction", enclosing);
    }
}
