namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string NextEngine = "ast-grep 0.45.1 + bounded-next-policy";

    private void NextFact(int n, string family, string kind, string capability, string role, int operand, string[] tags, string[] cwe,
        JavaScriptRoute route, string confidence = "high", ResolvedSymbol? symbol = null, string engine = NextEngine)
    {
        if (!ValidSite(n)) return;
        Procedural(n, family, kind, capability, new() { [role] = operand }, cwe, tags, confidence, engine, symbol);
        var key = (Label + "-" + family, n);
        var e = observations[key];
        observations[key] = e with { Context = e.Context with { HttpRoutes = [route] } };
    }

    private void CollectPages()
    {
        string rooted = "/" + path;
        int pages = rooted.LastIndexOf("/pages/", StringComparison.Ordinal);
        if (pages < 0) return;
        string page = Path.ChangeExtension(rooted[(pages + 7)..], null);
        if (page.StartsWith("api/", StringComparison.Ordinal) || page.StartsWith('_') || page is "404" or "500") return;
        var route = new JavaScriptRoute("GET", "/" + (page == "index" ? "" : page.EndsWith("/index", StringComparison.Ordinal) ? page[..^6] : page));
        for (int fn = 1; fn < tree.Count; fn++)
        {
            if (!Function(Kind(fn)) || FunctionName(fn) != "getServerSideProps" || !tree.Ancestors(fn).Take(3).Any(n => Kind(n) == "export_statement")) continue;
            NextFact(fn, "nextjs-pages-ssr-entrypoint", "entrypoint", "http_request_handling", "ssr_handler", fn,
                ["nextjs", "pages-router", "get-server-side-props", "entrypoint"], ["CWE-20"], route);
            int first = Parameters(fn).FirstOrDefault(-1);
            if (Kind(first) != "identifier") continue;
            string context = Text(first);
            foreach (int n in BodyNodes(fn).Where(i => Kind(i) == "member_expression"))
            {
                if (Lookup(context, n)?.Declaration != fn) continue;
                var parts = Member(n).Split('.');
                if (parts.Length < 2 || parts[0] != context || parts[1] is not ("query" or "params") &&
                    !(parts.Length > 2 && parts[1] == "req" && parts[2] is "cookies" or "headers")) continue;
                NextFact(n, "nextjs-pages-ssr-request-source", "source", "http_request_data", "value", n,
                    ["nextjs", "pages-router", "get-server-side-props", "attacker-controlled"], ["CWE-20"], route);
            }
        }
    }

    private JavaScriptRoute NextAccess(int fn, JavaScriptRoute route, string request, bool pages)
    {
        var body = BodyNodes(fn).ToArray();
        if (pages)
        {
            var methods = new HashSet<string>(StringComparer.Ordinal);
            foreach (int n in body.Where(n => Kind(n) == "binary_expression"))
            {
                int left = Field(n, "left"), right = Field(n, "right");
                if (Member(right) == request + ".method") (left, right) = (right, left);
                if (Member(left) == request + ".method" && QuotedRoute(right) is {} m && Verb(m.ToUpperInvariant())) methods.Add(m.ToUpperInvariant());
            }
            if (methods.Count == 1) route = route with { Method = methods.Single() };
        }
        foreach (int d in body.Where(n => Kind(n) == "variable_declarator"))
        {
            int value = Field(d, "value");
            if (Kind(value) == "await_expression") value = Children(value).FirstOrDefault(-1);
            if (Kind(value) != "call_expression") continue;
            string observed = Member(Callee(value));
            string? target = Resolve(observed, value).Name;
            if (pages ? target is not ("next-auth.getServerSession" or "next-auth/next.getServerSession") : target != "@/lib/auth.getUserFromRequest") continue;
            string principal = Text(Field(d, "name"));
            foreach (int branch in body.Where(i => i > d && Kind(i) == "if_statement"))
            {
                string condition = Compact(Text(Field(branch, "condition"))).Trim('(', ')');
                if (condition != "!" + principal && condition != principal + "==null" && condition != principal + "===null") continue;
                string consequence = Compact(Text(Field(branch, "consequence")));
                if (consequence.Contains("return") && (consequence.Contains("status:401") || consequence.Contains("status(401)")))
                    return route with { Access = "authenticated", Guards = [observed + ":rejects-401"] };
            }
        }
        return route;
    }

    private void CollectNextResponse(int fn, string request, JavaScriptRoute route)
    {
        var sources = observations.Where(p => p.Value.RuleId == Label + "-serverless-request-source" && Contains(fn, p.Key.Node))
            .OrderBy(p => p.Key.Node).Select(p => p.Value).ToArray();
        foreach (int n in BodyNodes(fn))
        {
            if (Kind(n) == "member_expression" && Text(Field(n, "property")) == "name" && ValueBinding(Field(n, "object")) is {} file)
            {
                int read = file.Value;
                if (Kind(read) == "as_expression") read = Children(read).FirstOrDefault(-1);
                int member = Callee(read);
                if (Kind(read) == "call_expression" && Text(Field(member, "property")) == "get" && ValueBinding(Field(member, "object")) is {} form &&
                    Normalize(Text(form.Value)).TrimStart().EndsWith(request + ".formData()", StringComparison.Ordinal))
                    NextFact(n, "nextjs-web-file-uploaded-path", "source", "uploaded_file_path", "path", n,
                        ["nextjs", "web-file", "uploaded-filename", "attacker-controlled", "verify-generated-name-and-public-serving-policy"], ["CWE-434", "CWE-22"], route);
            }
            if (Kind(n) is not ("call_expression" or "new_expression")) continue;
            string observed = Member(Callee(n));
            var args = Children(Field(n, "arguments")).ToArray();
            if (args.Length == 0) continue;
            int first = args[0];
            if (observed.Split('.')[^1] == "updateRow" && args.Length >= 3 && Kind(args[2]) == "identifier" && ValueBinding(args[2]) is {} assigned &&
                Normalize(Text(assigned.Value)) == "await" + request + ".json()")
            {
                NextFact(n, "nextjs-whole-body-persistence", "sink", "resource_access", "assigned_fields", args[2],
                    ["nextjs", "mass-assignment", "request-object-written-whole", "verify-model-field-allowlist", "recommendation:fix-application"],
                    ["CWE-915"], route, engine: "ast-grep 0.45.1 + bounded-node-object-input");
                var key = (Label + "-nextjs-whole-body-persistence", n);
                string[] related = sources.Where(e => e.Captures?.GetValueOrDefault("value")?.Text == Text(args[2])).Select(e => e.Id).ToArray();
                if (related.Length > 0 && observations.TryGetValue(key, out var item)) observations[key] = item with { RelatedEvidence = related };
            }
            if (Resolve(observed, n).Name == "next/server.NextResponse.redirect")
            {
                string candidate = Normalize(Text(first));
                int catchClause = tree.Ancestors(n).TakeWhile(i => i != fn).FirstOrDefault(i => Kind(i) == "catch_clause", -1);
                if (catchClause >= 0 && Kind(tree[catchClause].Parent) == "try_statement" && candidate.StartsWith("newURL(") && candidate.EndsWith(".origin).toString()") &&
                    Compact(Text(tree[catchClause].Parent)).Contains("newURL(" + candidate[7..].Split(',')[0] + ")"))
                    NextFact(n, "nextjs-relative-redirect-control", "validation", "redirect_destination_validation", "location", first,
                        ["nextjs", "app-router", "redirect", "relative-fallback", "same-origin-base", "control"], [], route, "medium", new("web.URL", Text(first), "alias", "high"), ServerlessEngine);
                else NextFact(n, "nextjs-response-redirect", "sink", "redirect", "location", first,
                    Literal(first).State == "known" ? ["nextjs", "app-router", "http-response", "redirect"] :
                    ["nextjs", "app-router", "http-response", "redirect", "review-origin:decision-critical", "review-language:" + Label], ["CWE-601"], route,
                    "medium", new("next/server.NextResponse.redirect", observed, "alias", "high"), ServerlessEngine);
            }
            else if (Kind(n) == "new_expression" && observed == "Response" && Lookup(observed, n) == null && args.Length > 1)
            {
                string options = Compact(Text(args[1])).ToLowerInvariant();
                if (options.Contains("content-type") && options.Contains("text/html"))
                    NextFact(n, "nextjs-response-html-output", "sink", "html_output", "content", first, ["nextjs", "app-router", "http-response", "html", "explicit-content-type"],
                        ["CWE-79"], route, "medium", new("web.Response", "Response", "alias", "high"), ServerlessEngine);
            }
            if (sources.Length != 0)
                foreach (string rule in new[] { "nextjs-response-redirect", "nextjs-response-html-output", "nextjs-relative-redirect-control" })
                {
                    var key = (Label + "-" + rule, n);
                    if (observations.TryGetValue(key, out var item)) observations[key] = item with { RelatedEvidence = sources.Select(e => e.Id).ToArray() };
                }
        }
    }
}

internal sealed partial class JavaScriptDocument
{
    private void CollectNextAuth()
    {
        if (!moduleNames.Any(m => m is "next-auth" or "next-auth/jwt")) return;
        for (int fn = 1; fn < tree.Count; fn++)
        {
            if (!Function(Kind(fn)) || !ValidSite(fn)) continue;
            string name = FunctionName(fn);
            if (name == "middleware" && tree.Ancestors(fn).Take(3).Any(i => Kind(i) == "export_statement"))
            {
                var body = BodyNodes(fn).ToArray();
                int token = body.FirstOrDefault(i => Kind(i) == "call_expression" && Resolve(Member(Callee(i)), i).Name == "next-auth/jwt.getToken", -1);
                if (token < 0 || !body.Any(i => Kind(i) == "if_statement" && Compact(Text(Field(i, "condition"))) == "(!token)" &&
                    body.Any(j => Contains(Field(i, "consequence"), j) && Kind(j) == "call_expression" && Resolve(Member(Callee(j)), j).Name == "next/server.NextResponse.redirect"))) continue;
                NextFact(fn, "nextauth-middleware-token-guard", "guard", "authentication", "middleware_guard", fn,
                    ["nextjs", "nextauth", "middleware", "token-check", "redirects-unauthenticated", "coverage-depends-on-matcher-and-route-policy"], [],
                    new("ANY", "<next-middleware-matcher>", "authenticated", [Member(Callee(token)) + ":redirects-unauthenticated"]));
            }
            if (name != "authorize") continue;
            var wrappers = tree.Ancestors(fn).Where(i => Kind(i) == "call_expression").ToArray();
            int registration = wrappers.FirstOrDefault(i => Resolve(Member(Callee(i)), i).Name == "next-auth", -1);
            if (registration < 0 || !wrappers.Any(i => Contains(registration, i) && Resolve(Member(Callee(i)), i).Name == "next-auth/providers/credentials")) continue;
            int p = Parameters(fn).FirstOrDefault(-1);
            int identity = -1, password = -1, literal = -1;
            foreach (int cmp in BodyNodes(fn).Where(i => Kind(i) == "binary_expression" && Text(Field(i, "operator")) is "==" or "==="))
            {
                int left = Field(cmp, "left"), right = Field(cmp, "right");
                if (Kind(left) != "member_expression" || Text(Field(left, "object")) != Text(p) || QuotedRoute(right) == null) continue;
                switch (Text(Field(left, "property")).ToLowerInvariant())
                {
                    case "login" or "username" or "email" when identity < 0: identity = left; break;
                    case "password" or "passcode" when password < 0: password = left; literal = right; break;
                }
            }
            if (identity < 0 || password < 0 || !BodyNodes(fn).Any(i => Kind(i) == "return_statement" && Kind(Children(i).FirstOrDefault(-1)) == "object") ||
                BodyNodes(fn).Any(i => Kind(i) == "call_expression" && Member(Callee(i)).Split('.')[^1] == "compare")) continue;
            NextFact(fn, "nextauth-hardcoded-credentials", "security_configuration", "authentication", "identity_field", identity,
                ["nextjs", "nextauth", "credentials-provider", "literal-username-and-password", "application-owned-authentication", "recommendation:fix-application"],
                ["CWE-798", "CWE-1392"], new("ANY", NextPagesPath() ?? "/api/auth/[...nextauth]"));
            var observation = observations[(Label + "-nextauth-hardcoded-credentials", fn)];
            observation.Captures!["password_field"] = Capture(password);
            observation.Captures["password_literal"] = new("<redacted fixed credential>", Location(literal));
            int options = Children(Field(registration, "arguments")).FirstOrDefault(-1);
            foreach (int pair in Children(PropertyValue(options, "session")))
                if (Text(Field(pair, "key")) == "strategy") observation.Captures["session_strategy"] = Capture(pair);
        }
    }
}
