using AstGrep;

namespace Mehscan;

internal sealed partial class RustDocument
{
    private static bool CommandType(string type) => type is "std::process::Command" or "tokio::process::Command";
    private static bool PgClient(string type) => type is "postgres::Client" or "postgres::Transaction" or "tokio_postgres::Client" or "tokio_postgres::Transaction";
    private static bool ReqwestClient(string type) => type is "reqwest::Client" or "reqwest::blocking::Client" or
        "reqwest_middleware::ClientWithMiddleware";
    private static bool PathType(string type) => type is "std::path::Path" or "std::path::PathBuf";
    private static bool SqlQueryFunction(string name) => name is "sqlx::query" or "sqlx::query_as" or "sqlx::query_scalar" or
        "sqlx::query_with" or "sqlx::query_as_with" or "sqlx::query_scalar_with" or "diesel::sql_query" or "diesel::dsl::sql_query";
    private static bool AxumExtractor(string type) => type is "axum::extract::Path" or "axum::extract::Query" or "axum::extract::Json" or
        "axum::extract::Form" or "axum::Json" or "axum::Form";
    private static bool ActixExtractor(string type) => type is "actix_web::web::Path" or "actix_web::web::Query" or
        "actix_web::web::Json" or "actix_web::web::Form" or "actix_web::web::Bytes";
    private RustProject project = null!;

    internal void BindProject(RustProject index) => project = index;

    internal void Collect(PatternSet<RulePattern> catalog, IReadOnlyDictionary<string, RuleDefinition> rules, bool includeReviewQuestions)
    {
        definitions = rules;
        CollectFilesystemControls();
        foreach (var hit in Scanner.Matches(tree, source, catalog, true, null, p => UsesCatalogPattern(p.Definition.Id)))
        {
            string rule = hit.Rule.Definition.Id;
            if (!Admitted(hit.Node)) continue;
            var operands = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var (role, variable) in hit.Rule.Captures)
                if (hit.Matcher.CaptureFirstNode(variable) is int n) operands.Add(role, n);
            if (Accepts(hit.Node, Site(hit.Node), rule, operands))
                Catalog(hit.Node, rule, operands);
        }

        CollectExtractors();
        foreach (int n in calls)
        {
            var call = Site(n);
            string canonical = call.Receiver < 0 ? CallPath(call) : "";
            CollectFilesystem(call, canonical);
            CollectDatabase(call, canonical);
            CollectProcess(call, canonical);
            CollectOutbound(call, canonical);
            CollectWeb(call, canonical);
        }
        CollectCommandHandoffs();
        CollectForwardedFileInputs();
        CollectFixedFormats();
        CollectPolicies();
        CollectRawSlices();
        if (includeReviewQuestions) CollectReviewBoundaries();
    }

    private static bool UsesCatalogPattern(string id) => id is
        "rust-url-destination-validation" or "rust-path-containment-check" or "rust-permissive-cors-review" or
        "rust-iron-request-data" or "rust-iron-response-body" or "rust-actix-request-data" or "rust-actix-html-output" or
        "rust-extended-nosql-query" or "rust-extended-sql-query" or "rust-extended-ldap-query" or "rust-extended-dynamic-expression";

    private bool Accepts(int n, Call call, string id, Dictionary<string, int> operands)
    {
        int receiver = call.Arguments == null ? -1 : call.Receiver;
        string ReceiverType() => Type(receiver);
        string FunctionPath() => CallPath(call);
        switch (id)
        {
            case "rust-url-destination-validation":
                return Type(operands.GetValueOrDefault("endpoint", -1)) == "url::Url";
            case "rust-path-containment-check":
                return PathType(ReceiverType());
            case "rust-iron-request-data":
                return Kind(receiver) == "field_expression" && Named(receiver, "field") == "url" &&
                    IronRequest(Field(receiver, "value"));
            case "rust-iron-response-body":
                return FunctionPath() == "iron::Response::with" || ironPrelude && Text(call.Function) == "Response::with" &&
                    !IsHidden(n, "Response", localValue: false);
            case "rust-actix-request-data":
                int root = call.Method == "get" ? Site(receiver).Receiver : receiver;
                return Type(root) is "actix_web::HttpRequest" or "actix_web::dev::ServiceRequest";
            case "rust-actix-html-output":
                var content = Site(receiver);
                var builder = Site(content.Receiver);
                return builder.Method is "Ok" or "Created" or "BadRequest" or "Unauthorized" or "Forbidden" or "NotFound" or "InternalServerError" &&
                    CallPath(builder) == "actix_web::HttpResponse::" + builder.Method;
            case "rust-permissive-cors-review":
                return PermissiveCors(call, FunctionPath());
            case "rust-extended-nosql-query":
                return ReceiverType() is "mongodb::Collection" or "mongodb::sync::Collection";
            case "rust-extended-sql-query":
                return ReceiverType() is "rusqlite::Connection" or "tokio_postgres::Client" or "postgres::Client" or "mysql::Conn" or "mysql::PooledConn";
            case "rust-extended-ldap-query":
                return ReceiverType() == "ldap3::Ldap";
            case "rust-extended-dynamic-expression":
                return ReceiverType() == "rhai::Engine";
            default:
                return false;
        }
    }

    private bool IronRequest(int n) => Type(n) == "iron::Request" || ironPrelude && Type(n) == "Request" && !IsHidden(n, "Request", false);

    private bool PermissiveCors(Call call, string canonical)
    {
        if (canonical is "tower_http::cors::CorsLayer::permissive" or "tower_http::cors::CorsLayer::very_permissive") return true;
        int n = call.Node;
        return call.Method switch
        {
            "allow_any_origin" => CallOrigin(call.Receiver, 0) is int origin && origin >= 0 &&
                Canonical(origin, Text(Site(origin).Function)) == "warp::cors",
            "allow_origin" => Type(call.Receiver) == "tower_http::cors::CorsLayer" &&
                (String(call.Arg(0)) == "*" || Canonical(n, Text(call.Arg(0))) == "tower_http::cors::Any"),
            "set" => Canonical(n, Text(call.Arg(0))) == "iron::headers::AccessControlAllowOrigin::Any",
            _ => false
        };
    }

    private void CollectDatabase(Call call, string canonical)
    {
        int n = call.Node;
        bool sql = SqlQueryFunction(canonical) && call.Arguments.Length is 1 or 2 ||
            call.Receiver >= 0 && PgClient(Type(call.Receiver)) &&
            (call.Method is "query" or "query_one" or "query_opt" or "execute" && call.Arguments.Length == 2 ||
             call.Method is "simple_query" or "batch_execute" && call.Arguments.Length == 1);
        if (sql)
        {
            int parameters = call.Arg(1);
            Catalog(n, "rust-database-query", Operands(("database", call.Receiver), ("query", call.Arg(0)), ("parameters", parameters)));
            if (parameters >= 0 && PlaceholderQuery(call.Arg(0)))
                Catalog(n, "rust-sql-parameterization", Operands(("database", call.Receiver), ("query", call.Arg(0)), ("parameters", parameters)));
        }
        if (call.Method != "bind" || call.Arguments.Length != 1 || CallOrigin(call.Receiver, 0) is not (>= 0 and var origin)) return;
        var query = Site(origin);
        if (SqlQueryFunction(CallPath(query)) && PlaceholderQuery(query.Arg(0)))
            Catalog(n, "rust-sql-parameterization", Operands(("query_function", query.Function), ("query", query.Arg(0)), ("value", call.Arg(0))));
    }

    private bool PlaceholderQuery(int n)
    {
        if (Literal(n).Value is not StringLiteral { Value: var sql }) return false;
        for (int i = 0; i < sql.Length; i++)
            if (sql[i] == '?' || sql[i] == '$' && i + 1 < sql.Length && char.IsAsciiDigit(sql[i + 1])) return true;
        return false;
    }

    private void CollectWeb(Call call, string canonical)
    {
        int n = call.Node, arg = call.Arg(0);
        if (call.Arguments.Length == 0 && canonical is "tower_http::cors::CorsLayer::permissive" or "tower_http::cors::CorsLayer::very_permissive")
            Catalog(n, "rust-permissive-cors-review", Operands());
        if (call.Arguments.Length == 1)
        {
            switch (canonical)
            {
                case "url::Url::parse" or "reqwest::Url::parse":
                    Catalog(n, "rust-url-parsing", Operands(("value", arg)));
                    break;
                case "axum::response::Html":
                    Catalog(n, "rust-axum-html-output", Operands(("content", arg)));
                    break;
                case "axum::response::Redirect::to" or "axum::response::Redirect::temporary" or "axum::response::Redirect::permanent":
                    Catalog(n, "rust-axum-http-redirect", Operands(("location", arg)));
                    break;
                case "rocket::response::content::RawHtml":
                    Synthetic(n, "rust-rocket-html-output", "sink", "html_output", Operands(("content", arg)),
                        ["CWE-79"], ["rust", "rocket", "html-output"], "high");
                    break;
                case "rocket::response::Redirect::to" or "rocket::response::Redirect::temporary" or
                    "rocket::response::Redirect::permanent" or "rocket::response::Redirect::see_other" or
                    "rocket::response::Redirect::found" or "rocket::response::Redirect::moved":
                    Synthetic(n, "rust-rocket-http-redirect", "sink", "redirect", Operands(("location", arg)),
                        ["CWE-601"], ["rust", "rocket", "redirect"], "high");
                    break;
                case "warp::reply::html":
                    Catalog(n, "rust-warp-html-output", Operands(("content", arg)));
                    break;
                case "ammonia::clean":
                    Catalog(n, "rust-ammonia-html-sanitization", Operands(("value", arg)));
                    break;
                case "serde_json::from_str" or "serde_json::from_slice" or "serde_yaml::from_str" or "toml::from_str" or "bincode::deserialize":
                    Catalog(n, "rust-data-deserialization", Operands(("payload", arg)),
                        tags: [.. definitions["rust-data-deserialization"].Tags, "review:source-flow-required"]);
                    break;
            }
            if (call.Method is "danger_accept_invalid_certs" or "danger_accept_invalid_hostnames" &&
                BuilderType(call.Receiver) is "reqwest::ClientBuilder" or "reqwest::blocking::ClientBuilder")
                Catalog(n, "rust-reqwest-tls-verification", Operands(("client", call.Receiver), ("verification", arg)));
        }
        if (call.Method == "map" && call.Arguments.Length == 1 && Kind(arg) == "closure_expression" &&
            WarpInput(call.Receiver, 0))
        {
            foreach (int parameter in Children(Field(arg, "parameters")))
            {
                int name = Kind(parameter) == "parameter" ? Field(parameter, "pattern") : parameter;
                if (Kind(name) == "identifier")
                    Synthetic(name, "rust-warp-path-parameter", "source", "http_request_data",
                        Operands(("controller_call", n), ("parameter", name)), ["CWE-20"], ["http", "request", "warp", "external-input"]);
            }
        }
    }

    private bool WarpInput(int expression, int depth)
    {
        if (depth >= BindingDepth || CallOrigin(expression, 0) is not (>= 0 and var n)) return false;
        var call = Site(n);
        return CallPath(call) == "warp::path::param" ||
            call.Method == "and" && (WarpInput(call.Receiver, depth + 1) || WarpInput(call.Arg(0), depth + 1));
    }

    private void CollectExtractors()
    {
        foreach (int pattern in patterns)
        {
            int p = Parent(pattern);
            if (Kind(p) != "parameter" || Kind(Function(pattern)) != "function_item") continue;
            int extractor = Field(pattern, "type");
            var type = DeclaredType(Field(p, "type"));
            string visible = Canonical(pattern, Text(extractor), localValue: false);
            int parameter = Children(pattern).FirstOrDefault(n => n != extractor, -1);
            if (parameter < 0 || type != visible) continue;
            if (AxumExtractor(type))
                Catalog(pattern, "rust-axum-request-extractor", Operands(("extractor", extractor), ("parameter", parameter)));
            else if (ActixExtractor(type))
                AddActixExtractor(pattern, parameter);
            else if (RocketExtractor(type) is {} role && RocketRoute(Function(pattern)) != null)
                AddRocketInput(parameter, role);
        }
        foreach (int function in functions)
        {
            string? route = RocketRoute(function);
            foreach (int parameter in Children(Field(function, "parameters")))
            {
                int name = Field(parameter, "pattern");
                if (Kind(name) != "identifier") continue;
                string type = DeclaredType(Field(parameter, "type"));
                if (ActixExtractor(type)) AddActixExtractor(name, name);
                else if (route != null && (RocketExtractor(type) ?? (RouteBinds(route, Text(name)) ? "route" : null)) is {} role)
                    AddRocketInput(name, role);
            }
        }
    }

    private void AddActixExtractor(int node, int parameter) =>
        Synthetic(node, "rust-actix-request-extractor", "source", "http_request_data", Operands(("parameter", parameter)),
            ["CWE-20"], ["http", "request", "actix-web", "extractor"]);

    private void CollectPolicies()
    {
        foreach (int n in writes)
        {
            int left = Field(n, "left"), right = Field(n, "right");
            if (Kind(left) != "field_expression" || Boolean(right) != false || Type(Field(left, "value")) != "jsonwebtoken::Validation") continue;
            string field = Named(left, "field");
            string? cwe = field switch { "validate_exp" => "CWE-613", "validate_aud" => "CWE-287", _ => null };
            if (cwe != null)
                Synthetic(n, "rust-jwt-" + (field == "validate_exp" ? "expiration" : "audience") + "-validation-disabled",
                    "security_configuration", "authentication", Operands(("verification", right)), [cwe], ["jwt", "jsonwebtoken", "explicit-security-disable"]);
        }
    }

    private int CallOrigin(int expression, int depth)
    {
        if (depth >= BindingDepth) return -1;
        int n = Unwrap(expression);
        if (Kind(n) == "identifier" && Lookup(n, Text(n)) is { Value: >= 0 } binding && Stable(binding, n))
            return CallOrigin(binding.Value, depth + 1);
        return Kind(n) == "call_expression" ? n : -1;
    }

    private string BuilderType(int n, int depth = 0)
    {
        if (depth >= BindingDepth) return "";
        string type = Type(n);
        if (type.Length != 0) return type;
        if (CallOrigin(n, 0) < 0) return "";
        var call = Site(CallOrigin(n, 0));
        return call.Method is "danger_accept_invalid_certs" or "danger_accept_invalid_hostnames" or "timeout" or "default_headers" or
            "redirect" or "proxy" or "no_proxy" or "user_agent" ? BuilderType(call.Receiver, depth + 1) : "";
    }
}
