namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string FastifyEngine = "ast-grep 0.45.1 + bounded-fastify-boundary";

    private void CollectFastify()
    {
        if (!moduleNames.Any(m => m is "fastify" or "fastify-plugin" || m.StartsWith("@fastify/", StringComparison.Ordinal))) return;
        var instances = new HashSet<Binding>();
        foreach (int fn in calls)
        {
            string? module = Resolve(Member(Callee(fn)), fn).Name;
            int owner = tree[fn].Parent;
            if (module == "fastify" && Kind(owner) == "variable_declarator" && Lookup(Text(Field(owner, "name")), owner) is {} instance)
                instances.Add(instance);
            if (module == "fastify-plugin" && Children(Field(fn, "arguments")).FirstOrDefault(-1) is int callback && Function(Kind(callback)))
                AddParameter(callback);
        }
        void AddParameter(int fn)
        {
            int p = Parameters(fn).FirstOrDefault(-1);
            if (p >= 0 && Lookup(Text(p), p) is {} binding) instances.Add(binding);
        }
        for (int fn = 1; fn < tree.Count; fn++)
        {
            if (!Function(Kind(fn))) continue;
            int parameter = Children(Field(fn, "parameters")).FirstOrDefault(-1);
            string annotation = Text(Field(parameter, "type")).TrimStart(':').Trim();
            string declared = Text(Field(tree[fn].Parent, "type")).TrimStart(':').Trim().Split('<')[0];
            if (ImportedType(annotation) == "fastify.FastifyInstance" || ImportedType(declared).StartsWith("fastify.FastifyPlugin", StringComparison.Ordinal) ||
                ImportedType(declared).StartsWith("@fastify/type-provider-typebox.FastifyPlugin", StringComparison.Ordinal)) AddParameter(fn);
        }
        foreach (int c in calls)
        {
            string[] parts = Member(Callee(c)).Split('.');
            if (parts.Length != 2 || Lookup(parts[0], c) is not {} binding || !instances.Contains(binding)) continue;
            var args = Children(Field(c, "arguments")).ToArray();
            if (args.Length == 0) continue;
            JavaScriptRoute? route = null;
            void Emit(int at, string rule, string kind, string capability, string role, int value, string[] tags,
                string? canonical = null, string? observed = null, string? cwe = null, string? text = null)
            {
                if (!ValidSite(at)) return;
                Procedural(at, "fastify-" + rule, kind, capability, new() { [role] = value }, cwe == null ? [] : [cwe], tags,
                    "medium", FastifyEngine, canonical == null ? null : new(canonical, observed!, "alias", "high"));
                var key = (Label + "-fastify-" + rule, at);
                var item = observations[key];
                if (text != null) item.Captures![role] = new(text, Location(value));
                if (route != null) observations[key] = item with { Context = item.Context with { HttpRoutes = [route] } };
            }
            if (parts[1] == "register")
            {
                string plugin = Text(args[0]);
                var module = Resolve(plugin, c).Name;
                (string Rule, string Capability, string[] Tags)? config = module switch
                {
                    "@fastify/helmet" => ("helmet-registration", "http_header_output", ["http", "headers", "helmet", "fastify", "context-only"]),
                    "@fastify/cors" => ("cors-registration", "cors_configuration", ["http", "cors", "fastify", "context-only", "needs-effective-policy-review"]),
                    "@fastify/multipart" => ("multipart-registration", "file_upload", ["http", "upload", "multipart", "fastify", "context-only"]),
                    "@fastify/session" or "@fastify/cookie" => ("cookie-session-registration", "cookie_configuration", ["http", "cookie", "session", "fastify", "context-only"]),
                    "@fastify/rate-limit" => ("rate-limit-registration", "http_request_handling", ["http", "rate-limit", "fastify", "context-only"]), _ => null
                };
                if (config is {} cfg) Emit(c, cfg.Rule, "security_configuration", cfg.Capability, "plugin", args[0], cfg.Tags, module, plugin);
                continue;
            }
            static bool RoleGuard(string s) => new[] { "role", "admin", "moderator", "permission", "isallowed", "verifyaccess" }.Any(v => s.Contains(v, StringComparison.OrdinalIgnoreCase));
            if (parts[1] == "addHook")
            {
                string? stage = QuotedRoute(args[0]);
                if (stage is not ("onRequest" or "preValidation" or "preHandler") || args.Length < 2) continue;
                string handler = Text(args[1]);
                if (!new[] { "auth", "session", "user", "jwt", "role", "admin", "moderator", "permission", "access" }.Any(v => handler.Contains(v, StringComparison.OrdinalIgnoreCase))) continue;
                Emit(c, "lifecycle-guard", "guard", RoleGuard(handler) ? "authorization" : "authentication", "hook", c,
                    ["http", "guard", "fastify", "lifecycle-hook", "needs-scope-verification"], "fastify.addHook", Text(Callee(c)), text: stage);
                continue;
            }
            string verb = parts[1].ToUpperInvariant();
            int fn = args.LastOrDefault(a => Function(Kind(a)), -1);
            if (!Verb(verb) || fn < 0) continue;
            int options = args.Skip(1).FirstOrDefault(a => Kind(a) == "object", -1);
            int guard = PropertyValue(options, "preHandler"), schema = PropertyValue(options, "schema");
            string? preHandler = guard < 0 ? null : Compact(Text(guard));
            route = new(verb, QuotedRoute(args[0]) ?? "<dynamic>", Guards: preHandler == null ? null : [preHandler]);
            Emit(c, "http-entrypoint", "entrypoint", "http_request_handling", "route", c, ["http", "entrypoint", "fastify"], "fastify.route", verb);
            if (preHandler != null) Emit(c, "route-pre-handler", "guard", RoleGuard(preHandler) ? "authorization" : "authentication", "guards", c,
                ["http", "guard", "fastify", "pre-handler", "needs-verification"], text: preHandler);
            if (schema >= 0)
            {
                List<string> tags = ["http", "validation", "fastify", "json-schema", "context-only"];
                foreach (var field in new[] { "body", "querystring", "params", "headers", "response" })
                    if (PropertyValue(schema, field) >= 0) tags.Add((field == "querystring" ? "query" : field) + "-schema");
                Emit(schema, "route-schema", "validation", "http_request_data", "schema", schema, [.. tags]);
            }
            var parameters = Parameters(fn);
            string? request = parameters.Length > 0 ? Text(parameters[0]) : null, reply = parameters.Length > 1 ? Text(parameters[1]) : null;
            var body = BodyNodes(fn).ToArray();
            bool html = body.Where(n => Kind(n) == "call_expression").Any(n =>
            {
                string name = Member(Callee(n));
                var values = Children(Field(n, "arguments")).Select(QuotedRoute).ToArray();
                return name == reply + ".type" && values is ["text/html"] ||
                    name == reply + ".header" && values.Length == 2 && string.Equals(values[0], "content-type", StringComparison.OrdinalIgnoreCase) && values[1] == "text/html";
            });
            foreach (int n in body)
            {
                if (Kind(n) is "member_expression" or "subscript_expression")
                {
                    string[] chain = Normalize(Text(n)).Split('.', '[');
                    if (chain.Length < 2 || chain[0] != request || chain[1] is not ("body" or "query" or "params" or "headers" or "cookies" or "ip" or "url" or "hostname")) continue;
                    int parent = tree[n].Parent;
                    if (Kind(parent) is "member_expression" or "subscript_expression" && Field(parent, "object") == n || !ValidSite(n)) continue;
                    Emit(n, "request-data", "source", "http_request_data", "value", n, ["http", "request", "attacker-controlled", "fastify"], "fastify.FastifyRequest", request, "CWE-20");
                    observations[(Label + "-fastify-request-data", n)].Captures!["field"] = new(chain[1], Location(n));
                    continue;
                }
                if (Kind(n) != "call_expression") continue;
                int callee = Callee(n);
                string observed = Compact(Text(callee));
                string method = Text(Field(callee, "property"));
                string name = Member(Field(callee, "object"));
                var values = Children(Field(n, "arguments")).ToArray();
                if (name == request && method is "file" or "files")
                    Emit(n, "uploaded-file", "source", "uploaded_file_content", "file", n, ["http", "request", "upload", "attacker-controlled", "fastify"], "fastify.FastifyRequest.file", observed, "CWE-434");
                if (reply == null || values.Length == 0 || name != reply && !(observed.StartsWith(reply + ".type(", StringComparison.Ordinal) && method == "send")) continue;
                const string prefix = "fastify.FastifyReply.";
                if (method == "send" && html) Emit(n, "reply-html-output", "sink", "html_output", "content", values[0],
                    ["http", "response", "html", "fastify", "explicit-content-type"], prefix + method, observed, "CWE-79");
                if (method == "redirect") Emit(n, "reply-redirect", "sink", "redirect", "location", values[^1], Literal(values[^1]).State == "known" ?
                    ["http", "response", "redirect", "fastify"] : ["http", "response", "redirect", "fastify", "review-origin:decision-critical", "review-language:" + Label], prefix + method, observed, "CWE-601");
                if ((method == "type" || method == "header" && values.Length > 1 && string.Equals(QuotedRoute(values[0]), "content-type", StringComparison.OrdinalIgnoreCase)) && QuotedRoute(values[^1]) != null)
                    Emit(n, "reply-content-type", "security_configuration", "http_header_output", "content_type", values[^1], ["http", "response", "content-type", "fastify", "context-only"], prefix + method, observed);
                else if (method == "header" && values.Length >= 2 && QuotedRoute(values[1]) == null)
                    Emit(n, "reply-header-output", "sink", "http_header_output", "value", values[1], ["http", "response", "header", "fastify"], prefix + method, observed, "CWE-113");
                if (method is "download" or "sendFile") Emit(n, "reply-file", "sink", "filesystem_read", "path", values[0], ["http", "response", "file", "fastify"], prefix + "sendFile", observed, "CWE-22");
            }
            foreach (var (key, item) in observations.Where(p => Contains(fn, p.Key.Node)).ToArray())
                if (!(item.Context.HttpRoutes?.Contains(route) ?? false))
                    observations[key] = item with { Context = item.Context with { HttpRoutes = [.. item.Context.HttpRoutes ?? [], route] } };
        }
    }
}
