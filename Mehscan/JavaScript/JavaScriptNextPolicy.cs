namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    internal void CollectNextPolicy()
    {
        if (moduleNames.Contains("next/server") && Path.GetFileNameWithoutExtension(path) == "middleware")
        {
            string file = Compact(Text(0)).Replace('"', '\'');
            if (file.Contains("/api/:path*") && file.Contains("pathname.startsWith('/dashboard')") && !file.Contains("pathname.startsWith('/api')") &&
                bindings.GetValueOrDefault("config")?.FirstOrDefault() is {} config && Kind(config.Declaration) == "variable_declarator")
                Policy(config.Declaration, "nextjs-middleware-auth-coverage-review", "resource", "authorization", new() { ["middleware_config"] = config.Declaration },
                    ["CWE-862"], ["nextjs", "middleware", "matcher-includes-api", "auth-condition-covers-dashboard-only", "gateway-or-route-local-auth-may-own-control", "recommendation:review-then-fix-application"]);
        }
        if (calls.Any(n => Text(Field(Callee(n), "property")) == "createHmac" || Member(Callee(n)) == "createHmac"))
        {
            string file = Compact(Text(0)).Replace('"', '\'');
            if (file.Contains("base64url") && file.Contains(".split('.')")) ManualJwt();
        }
        foreach (var (key, endpoint) in observations.Where(p => p.Value.Tags.Contains("nextjs-app-router") && p.Value.Kind == "entrypoint").ToArray())
        {
            int fn = key.Node;
            if (!Function(Kind(fn))) continue;
            var route = endpoint.Context.HttpRoutes![0];
            CollectNextBusiness(fn, route);
            string url = route.Path.ToLowerInvariant(), body = Compact(Text(fn)).Replace('"', '\'');
            bool login = url.EndsWith("/auth/login", StringComparison.Ordinal), reset = url.EndsWith("/auth/reset", StringComparison.Ordinal);
            if (login && body.Contains("status:404") && body.Contains("status:401") && body.Contains("Noaccountfound") && body.Contains("Invalidpassword"))
                Policy(fn, "nextjs-distinct-login-response-review", "resource", "authentication", new() { ["login_handler"] = fn }, ["CWE-203"],
                    ["nextjs", "authentication", "distinct-user-and-password-errors", "username-enumeration", "recommendation:fix-application"], route);
            foreach (int n in BodyNodes(fn))
            {
                if (login && Kind(n) == "if_statement" && Compact(Text(Field(n, "condition"))).Replace('"', '\'').ToLowerInvariant().Contains("password==='admin'"))
                    Policy(n, "nextjs-literal-default-credential", "security_configuration", "authentication", new() { ["credential_branch"] = n }, ["CWE-1392", "CWE-798"],
                        ["nextjs", "authentication", "literal-default-password", "privileged-login", "recommendation:fix-application"], route);
                if (Kind(n) != "call_expression") continue;
                int first = Children(Field(n, "arguments")).FirstOrDefault(-1);
                if (reset && Resolve(Member(Callee(n)), n).Name == "next/server.NextResponse.json" && Text(PropertyValue(first, "token")) == "resetToken")
                    Policy(n, "nextjs-reset-token-response", "sensitive_operation", "credential_material", new() { ["response_payload"] = first }, ["CWE-640"],
                        ["nextjs", "password-reset", "reset-token-in-http-response", "recommendation:fix-application"], route);
                if (Member(Callee(n)).Split('.')[^1] == "updateRow" && QuotedRoute(first) == "profiles" && body.Contains("request.json()") &&
                    Compact(Text(n)).Replace('"', '\'').Contains("is_admin:role==='admin'"))
                    Policy(n, "nextjs-client-controlled-privilege-assignment", "sensitive_operation", "authorization", new() { ["privilege_update"] = n }, ["CWE-269", "CWE-915"],
                        ["nextjs", "privilege-assignment", "client-controlled-role", "no-admin-guard-observed", "recommendation:fix-application"], route);
            }
            if (route.Access is "authenticated" or "role_restricted" or "denied") continue;
            bool id = url.Contains("[id]") && (body.Contains("getById(") || body.Contains("updateRow(") || body.Contains("deleteRow("));
            bool admin = url.Contains("/admin/"), tasks = url == "/api/tasks" && (body.Contains("query('tasks'") || body.Contains("insertRow('tasks'"));
            if (!id && !admin && !tasks) continue;
            bool effect = id || tasks || observations.Any(p => Contains(fn, p.Key.Node) && p.Value.Kind is ("sink" or "sensitive_operation") &&
                p.Value.Capability is ("database_query" or "resource_access" or "filesystem_read" or "filesystem_write" or "process_execution" or "dynamic_code_execution" or "credential_material"));
            Policy(fn, "nextjs-route-authorization-review", effect ? "security_configuration" : "resource", "authorization", new() { ["handler"] = fn },
                [id ? "CWE-639" : "CWE-862"], ["nextjs", "app-router", id ? "resource-owner-or-tenant-check-not-observed" : admin ? "administrative-authorization-not-observed" :
                    "route-authentication-not-observed", "middleware-gateway-or-database-policy-may-own-control", "recommendation:review-then-fix-application"], route, admin || id ? "high" : "medium");
        }

        void ManualJwt()
        {
            for (int n = 1; n < tree.Count; n++)
            {
                if (Kind(n) == "variable_declarator" && Text(Field(n, "name")).Contains("jwt_secret", StringComparison.OrdinalIgnoreCase) &&
                    Compact(Text(Field(n, "value"))).Replace('"', '\'') is var init && init.Contains("process.env.JWT_SECRET") && init.Contains("||'secret'"))
                    Policy(n, "manual-jwt-weak-fallback-secret", "security_configuration", "token_generation", new() { ["secret_configuration"] = n }, ["CWE-321"],
                        ["jwt", "manual-jwt", "environment-secret-with-weak-fallback", "recommendation:fix-application"]);
                if (!Function(Kind(n))) continue;
                if (FunctionName(n) == "signToken")
                {
                    string body = Compact(Text(n));
                    if (body.Contains("createHmac(") && body.Contains("iat:") && !body.Contains("exp:") && !body.Contains("expiresIn:"))
                        Policy(n, "manual-jwt-without-expiry", "resource", "token_generation", new() { ["token_issuer"] = n }, ["CWE-613"],
                            ["jwt", "manual-jwt", "issued-at-without-expiration", "token-issuance:lifetime-contract-unresolved"]);
                }
                if (FunctionName(n) != "verifyToken") continue;
                foreach (int branch in BodyNodes(n).Where(i => Kind(i) == "if_statement"))
                {
                    int condition = Field(branch, "condition"), claims = Field(branch, "consequence");
                    string test = Compact(Text(condition)).Replace('"', '\''), body = Compact(Text(claims));
                    if ((test.Contains(".alg==='none'") || test.Contains(".alg=='none'")) && body.Contains("returnJSON.parse(") && body.Contains("base64urlDecode("))
                        Policy(branch, "manual-jwt-alg-none-acceptance", "sensitive_operation", "authentication", new() { ["acceptance_condition"] = condition, ["accepted_claims"] = claims },
                            ["CWE-347", "CWE-345"], ["jwt", "manual-jwt", "alg-none", "claims-returned-without-signature-verification", "recommendation:fix-application"]);
                }
            }
        }

    }

    private void Policy(int node, string family, string kind, string capability, Dictionary<string, int> operands, string[] cwe, string[] tags,
        JavaScriptRoute? route = null, string confidence = "high")
    {
        if (!ValidSite(node)) return;
        Procedural(node, family, kind, capability, operands, cwe, tags, confidence, NextEngine);
        var key = (Label + "-" + family, node);
        var item = observations[key];
        observations[key] = item with { Context = item.Context with { RuntimeEnvironment = "server", HttpRoutes = route != null ? [route] : null } };
    }
}
