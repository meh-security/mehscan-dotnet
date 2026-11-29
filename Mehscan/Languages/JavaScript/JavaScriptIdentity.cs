namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string IdentityEngine = "ast-grep 0.45.1 + bounded-node-identity-boundary";

    private void IdentityFact(int n, string family, string kind, string capability, string cwe, string[] tags, Dictionary<string, int>? captures = null)
    {
        if (!ValidSite(n)) return;
        Procedural(n, family, kind, capability, captures ?? [], [cwe], tags, kind == "guard" ? "high" : "medium", IdentityEngine);
        var key = (Label + "-" + family, n);
        if (captures == null) observations[key] = observations[key] with { Captures = null };
    }

    private void IdentityPair(int input, int sink, string sourceRule, string sinkRule, string sourceCapability, string sinkCapability,
        string role, string cwe, string[] tags, string reason)
    {
        if (!ValidSite(input) || !ValidSite(sink)) return;
        Procedural(input, sourceRule, "source", sourceCapability, new() { ["value"] = input }, [], ["bounded-identity-boundary"], "medium", IdentityEngine);
        var sourceKey = (Label + "-" + sourceRule, input);
        var sourceItem = observations[sourceKey] with { EnclosingSymbol = Enclosing(sink) };
        observations[sourceKey] = sourceItem;
        IdentityFact(sink, sinkRule, "sink", sinkCapability, cwe, tags, new() { [role] = input });
        var key = (Label + "-" + sinkRule, sink);
        var related = observations[key] with { RelatedEvidence = [sourceItem.Id] };
        observations[key] = related;
        Paths.Add(MakePath(sourceItem, related, [new("alias", related.Location, null, reason)], null, [cwe], false, "node_identity_boundary_relationship_is_syntactic"));
    }

    private void CollectIdentity()
    {
        string file = "/" + path.ToLowerInvariant();
        if (file.Contains("/test/") || file.Contains("/tests/") || file.Contains("/data/static/codefixes/")) return;
        bool sessionReported = false, rateReported = false;
        bool importsCors = moduleNames.Contains("cors");
        string compact = Compact(Text(0)).ToLowerInvariant();
        for (int n = 1; n < tree.Count; n++)
        {
            string kind = Kind(n);
            if (Function(kind) && compact.Contains("reset") && compact.Contains("token") && compact.Contains("password"))
            {
                string body = Compact(Text(n)).ToLowerInvariant();
                if (body.Contains("reset") && body.Contains("token") && body.Contains("password") && (body.Contains("verifyresettoken(") || body.Contains("validateresettoken(")))
                {
                    if (new[] { "deleteresettoken(", "invalidateresettoken(", "consumeresettoken(", ".destroy(", ".delete(" }.Any(body.Contains))
                        IdentityFact(n, "reset-token-consumed", "guard", "authentication", "CWE-640", ["password-reset", "one-time-token"]);
                    else IdentityPair(n, n, "reset-token", "reusable-reset-token", "credential_material", "authentication", "reset_token", "CWE-640",
                        ["password-reset", "token-not-consumed"], "a verified reset token reaches password reset without a recognized one-time consumption step");
                }
            }
            if (!sessionReported && kind == "return_statement" && compact.Contains("tokenmap:{}") && compact.Contains("this.tokenmap[") &&
                !compact.Contains("deletethis.tokenmap[") && !compact.Contains("this.tokenmap.delete(") && Normalize(Text(n)).Contains("this.tokenMap["))
            {
                int token = BodyNodes(n).FirstOrDefault(i => Kind(i) == "identifier" && Text(i).Equals("token", StringComparison.OrdinalIgnoreCase), n);
                IdentityPair(token, n, "session-token", "session-map-without-invalidation", "credential_material", "authentication", "session_token", "CWE-613",
                    ["session", "server-token-map", "no-invalidation"], "session or token lifecycle lacks a bounded expiry or invalidation control");
                sessionReported = true;
            }
            if (!rateReported && compact.Contains("trustproxy") && compact.Contains("x-forwarded-for") && tree[n].Named && tree[n].End - tree[n].Start <= 160)
            {
                var value = Compact(Text(n)).ToLowerInvariant();
                if (value.Length <= 96 && (value.Contains("headers['x-forwarded-for']") || value.Contains("headers[\"x-forwarded-for\"]")))
                {
                    int sink = tree.Ancestors(n).FirstOrDefault(i => Compact(Text(i)).Contains("keygenerator", StringComparison.OrdinalIgnoreCase), -1);
                    if (sink >= 0)
                    {
                        IdentityPair(n, sink, "forwarded-client-address", "spoofable-rate-limit-key", "http_request_data", "authentication", "client_key", "CWE-307",
                            ["rate-limit", "trust-proxy", "forwarded-for"], "attacker-controlled forwarded address selects the authentication rate-limit bucket");
                        rateReported = true;
                    }
                }
            }
            if (kind != "call_expression" || !ValidSite(n)) continue;
            string observed = Member(Callee(n));
            if (observed.Length == 0) continue;
            string method = observed.Split('.')[^1];
            int[] args = Children(Field(n, "arguments")).ToArray();
            if (args.Length == 0)
            {
                if (importsCors && RuntimeModuleTarget(Callee(n)) == "cors")
                    IdentityFact(n, "cors-wildcard-without-credentials", "security_configuration", "http_request_handling", "CWE-942",
                        ["cors", "wildcard", "credentials-disabled"]);
                continue;
            }
            if (method == "cookie" && args.Length >= 2 && QuotedRoute(args[0])?.ToLowerInvariant() is "token" or "jwt" or "session" or "sessionid" or "auth")
            {
                int opts = args.Length > 2 ? args[2] : -1;
                bool secure = Kind(PropertyValue(opts, "secure")) == "true", http = Kind(PropertyValue(opts, "httpOnly")) == "true";
                int policy = PropertyValue(opts, "sameSite");
                bool same = policy >= 0 && !string.Equals(QuotedRoute(policy), "none", StringComparison.OrdinalIgnoreCase);
                if (!secure) IdentityPair(args[1], n, "cookie-credential", "auth-cookie-missing-secure", "credential_material", "cookie_configuration", "secure_payload",
                    "CWE-614", ["cookie", "authentication", "missing-secure"], "authentication material reaches a cookie without Secure");
                if (!http) IdentityPair(args[1], n, "cookie-credential", "auth-cookie-missing-http-only", "credential_material", "cookie_configuration", "http_only_payload",
                    "CWE-1004", ["cookie", "authentication", "missing-http-only"], "authentication material reaches a cookie without HttpOnly");
                if (!same) IdentityFact(n, "auth-cookie-missing-same-site", "security_configuration", "cookie_configuration", "CWE-1275", ["cookie", "authentication", "missing-same-site"]);
                if (secure && http && same) IdentityFact(n, "auth-cookie-hardened", "guard", "cookie_configuration", "CWE-614", ["cookie", "authentication", "hardened"]);
            }
            string? canonical = Resolve(observed, n).Name;
            if (canonical is "jsonwebtoken.sign" or "jsonwebtoken.verify" && Lookup(observed.Split('.')[0], n)?.Target != null && args.Length >= 2)
                JwtOptions(n, canonical.EndsWith(".sign"), args);
            if (observed is "jwt.decode" or "security.decode")
            {
                string scope = Normalize(Text(Scope(n))).ToLowerInvariant();
                if (scope.Contains("returndecoded.data.") && !new[] { "jwt.verify(", "security.verify(", "jws.verify(" }.Any(scope.Contains))
                    IdentityPair(args[0], n, "unverified-jwt-token", "jwt-decode-as-identity", "http_request_data", "authentication", "unverified_token", "CWE-345",
                        ["jwt", "decode", "identity-without-verification"], "decoded JWT claims establish identity without signature verification");
            }
            if (method is "create" or "update" or "save" or "destroy" && compact.Contains("req.cookies") && compact.Contains("req.body"))
            {
                int owner = Scope(n);
                string scope = Normalize(Text(owner)).ToLowerInvariant();
                if (scope.Contains("req.cookies") && scope.Contains("req.body"))
                {
                    if (new[] { "csrfprotection", "verifycsrftoken", "doublecsrf", "x-csrf-token", "x-xsrf-token" }.Any(scope.Contains))
                        IdentityFact(n, "csrf-protection", "guard", "resource_access", "CWE-352", ["csrf", "state-change", "token-validated"]);
                    else if (BodyNodes(owner).FirstOrDefault(i => Kind(i) == "member_expression" && Member(i).StartsWith("req.cookies.", StringComparison.Ordinal), -1) is int cookie && cookie >= 0)
                        IdentityPair(cookie, n, "cookie-authentication", "cookie-authenticated-state-change", "http_request_data", "resource_access", "operation", "CWE-352",
                            ["csrf", "cookie-authentication", "state-change"], "cookie-authenticated request reaches a state-changing operation without a recognized CSRF control");
                }
            }
            if (canonical == "cors")
            {
                int origin = PropertyValue(args[0], "origin");
                if (Kind(origin) == "true" && Kind(PropertyValue(args[0], "credentials")) == "true")
                    IdentityPair(n, n, "request-origin", "permissive-cors-policy", "http_request_data", "http_request_handling", "policy", "CWE-942",
                        ["cors", "permissive-origin"], "an untrusted request origin reaches a permissive CORS policy");
                else if (Kind(origin) is "array" or "string" && QuotedRoute(origin) != "*")
                    IdentityFact(n, "cors-origin-allowlist", "guard", "http_request_handling", "CWE-942", ["cors", "origin-restricted"]);
            }
        }
    }

    private void JwtOptions(int n, bool signing, int[] args)
    {
        int opts = args.Length > 2 ? args[2] : -1;
        if (signing)
        {
            bool expiry = PropertyValue(opts, "expiresIn") >= 0;
            IdentityFact(n, expiry ? "jwt-expiry" : "jwt-without-expiry", expiry ? "guard" : "resource", "token_generation", "CWE-613",
                ["jwt", "signing", expiry ? "expiry-configured" : "missing-expiry"]);
            if (PropertyValue(opts, "algorithm") >= 0) IdentityFact(n, "jwt-signing-algorithm", "guard", "token_generation", "CWE-347", ["jwt", "signing", "algorithm-explicit"]);
            if (Literal(args[1]).Value is StringLiteral key && key.Value.Length > 0)
                IdentityPair(args[1], n, "hardcoded-jwt-key", "jwt-hardcoded-signing-key", "credential_material", "token_generation", "signing_key", "CWE-321",
                    ["jwt", "signing", "hardcoded-key"], "hardcoded key reaches JWT signing");
        }
        else
        {
            int algorithms = PropertyValue(opts, "algorithms");
            if (algorithms >= 0 && !Children(algorithms).Any(a => string.Equals(QuotedRoute(a), "none", StringComparison.OrdinalIgnoreCase)))
                IdentityFact(n, "jwt-algorithm-allowlist", "guard", "authentication", "CWE-347", ["jwt", "verification", "algorithm-allowlist"]);
            else IdentityFact(n, "jwt-verification-context", "resource", "authentication", "CWE-347", ["jwt", "verification", "algorithm-policy-context"], new() { ["token"] = args[0] });
        }
    }
}
