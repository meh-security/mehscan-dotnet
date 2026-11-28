namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private List<(int Index, int Scope)>? routePolicies;

    private void IdentityObservation(int node, IdentityRule rule, string[]? tags = null)
    {
        string kind = rule.Kind;
        tags ??= rule.Tags;
        if (rule == NullFallbackAuthorizationReview || rule == NullDefaultAuthorizationReview || rule == AuthMiddlewareOrderReview ||
            rule == ForwardedHeadersOrderReview || rule == SessionCookiePolicyReview)
        {
            kind = "resource";
            tags = [.. tags, "policy-occurrence:no-weak-decision"];
        }
        if (rule == AnonymousStateChangeReview || rule == MinimalAnonymousStateChangeReview || rule == AntiforgeryExemptionReview ||
            rule == MinimalAntiforgeryExemptionReview)
            (routePolicies ??= []).Add((Evidence.Count, Kind(node) == "attribute" ? FindAncestor(node, "method_declaration") : node));
        AddObservation(node, node, rule.Id, kind, rule.Capability, rule.Role, rule.Cwes, tags,
            "mehscan csharp-identity-policy 1", "medium", includeLiteral: false);
    }

    public void AttachRouteEffects()
    {
        if (routePolicies == null) return;
        var effects = Evidence.Where(e => e.Kind is "sink" or "sensitive_operation" && e.Capability is
            "database_query" or "resource_access" or "filesystem_read" or "filesystem_write" or "file_upload" or "process_execution" or "dynamic_code_execution")
            .OrderBy(e => e.Location.Start.ByteOffset).ThenBy(e => e.RuleId, StringComparer.Ordinal).ToArray();
        foreach (var (index, scope) in routePolicies)
        {
            if (scope < 0) continue;
            var item = Evidence[index];
            var related = effects.Where(e => tree[scope].Start <= e.Location.Start.ByteOffset && e.Location.End.ByteOffset <= tree[scope].End).ToArray();
            if (related.Length == 0) Evidence[index] = item with { Kind = "resource", Tags = [.. item.Tags, "route-policy:effect-not-established"] };
            else
            {
                item.Captures!.Add("effect", new(related[0].RuleId, related[0].Location));
                Evidence[index] = item with { RelatedEvidence = related.Select(e => e.Id).ToArray(), Tags = [.. item.Tags, "route-policy:observed-sensitive-effect"] };
            }
        }
    }

    public void CollectIdentity()
    {
        HashSet<int>? forwardedOptions = null;
        foreach (int creation in creations)
        {
            string type = Terminal(Text(tree.Field(creation, "type")).Trim().TrimEnd('?'));
            if (type == "TokenValidationParameters") TokenValidation(creation);
            if (type == "ForwardedHeadersOptions")
                foreach (int decl in tree.Ancestors(creation).Where(n => Kind(n) == "variable_declarator"))
                    (forwardedOptions ??= []).Add(decl);
        }
        if (forwardedOptions != null) foreach (int decl in forwardedOptions) ForwardedTrust(decl);
        for (int n = 0; n < tree.Count; n++)
        {
            if (Kind(n) == "assignment_expression") IdentityAssignment(n);
            else if (Kind(n) == "attribute") IdentityAttribute(n);
        }
        int authn = -1, authz = -1, forwarded = -1, firstMap = -1;
        foreach (int invocation in invocations)
        {
            int fn = tree.Field(invocation, "function");
            if (fn < 0) continue;
            string method = Kind(fn) == "member_access_expression" ? Name(fn) : Text(fn);
            switch (method)
            {
                case "UseAuthentication" when authn < 0: authn = invocation; break;
                case "UseAuthorization" when authz < 0: authz = invocation; break;
                case "UseForwardedHeaders" when forwarded < 0: forwarded = invocation; break;
                case "MapControllers" or "MapGet" or "MapPost" or "MapPatch" or "MapPut" or "MapDelete" when firstMap < 0: firstMap = invocation; break;
            }
            if (method is "AddCookie" or "AddSession" or "AllowCredentials" or "RequireAntiforgery" or "DisableAntiforgery" or "AllowAnonymous" ||
                tree.Text(invocation).IndexOf("SessionOptions"u8) >= 0)
                IdentityInvocation(invocation, Compact(Text(fn)));
        }
        if (authz >= 0)
        {
            int at = tree[authz].Start;
            if (authn >= 0 && tree[authn].Start > at || firstMap >= 0 && tree[firstMap].Start < at) IdentityObservation(authz, AuthMiddlewareOrderReview);
            else if (authn >= 0 && tree[authn].Start < at && (firstMap < 0 || at < tree[firstMap].Start)) IdentityObservation(authz, AuthMiddlewareOrderControl);
        }
        if (forwarded >= 0 && authn >= 0 && tree[forwarded].Start > tree[authn].Start) IdentityObservation(forwarded, ForwardedHeadersOrderReview);
    }

    private void ForwardedTrust(int decl)
    {
        int scope = tree.Ancestors(decl).FirstOrDefault(n => Kind(n) is "method_declaration" or "global_statement");
        string text = Compact(Text(scope)), name = Name(decl);
        if (text.Contains(name + ".KnownNetworks.Add(") || text.Contains(name + ".KnownProxies.Add("))
            IdentityObservation(decl, ForwardedHeadersTrustControl);
        else if (text.Contains(name + ".KnownNetworks.Clear()") && text.Contains(name + ".KnownProxies.Clear()"))
            IdentityObservation(decl, ForwardedHeadersTrustReview);
    }

    private static readonly string[] JwtValidationFlags = ["ValidateIssuer", "ValidateAudience", "ValidateLifetime", "ValidateIssuerSigningKey"];
    private void TokenValidation(int node)
    {
        string text = Compact(Text(node));
        if (text.Contains("RequireSignedTokens=false") || text.Contains("RequireExpirationTime=false") || JwtValidationFlags.Any(f => text.Contains(f + "=false")))
            IdentityObservation(node, JwtValidationReview);
        else if (JwtValidationFlags.All(f => text.Contains(f + "=true"))) IdentityObservation(node, JwtValidationControl);
    }

    private void IdentityAssignment(int n)
    {
        string left = Compact(Text(tree.Field(n, "left")));
        bool fallback = left.EndsWith(".FallbackPolicy", StringComparison.Ordinal);
        if (fallback || left.EndsWith(".DefaultPolicy", StringComparison.Ordinal))
        {
            string right = Compact(Text(tree.Field(n, "right")));
            if (right == "null") IdentityObservation(n, fallback ? NullFallbackAuthorizationReview : NullDefaultAuthorizationReview);
            else if (right.Contains("RequireAuthenticatedUser()")) IdentityObservation(n, fallback ? FallbackAuthorizationControl : DefaultAuthorizationControl);
        }
        string text = Compact(Text(n));
        int equals = text.LastIndexOf('=');
        if (equals < 0 || text[(equals + 1)..] != "false" || Terminal(text[..equals]) != "RequireHttpsMetadata") return;
        if (tree.Ancestors(n).Any(a => Kind(a) == "invocation_expression" && Terminal(Compact(Text(tree.Field(a, "function")))) == "AddJwtBearer"))
            IdentityObservation(n, JwtHttpsMetadataDisabled);
    }

    private void IdentityAttribute(int n)
    {
        string text = Compact(Text(n));
        if (text.StartsWith("Authorize", StringComparison.Ordinal)) { IdentityObservation(n, AuthorizeAttributeControl); return; }
        int method = FindAncestor(n, "method_declaration");
        if (method < 0) return;
        if (text is "ValidateAntiForgeryToken" or "AutoValidateAntiforgeryToken" or "ValidateAntiForgeryTokenAttribute" or "AutoValidateAntiforgeryTokenAttribute")
        { IdentityObservation(n, AntiforgeryControl); return; }
        bool anonymous = text.StartsWith("AllowAnonymous", StringComparison.Ordinal);
        if (!anonymous && !text.StartsWith("IgnoreAntiforgeryToken", StringComparison.Ordinal)) return;
        for (int attr = method + 1; attr < tree[method].Next; attr++)
            if (Kind(attr) == "attribute" && StateChangingAttribute(Compact(Text(attr))))
            { IdentityObservation(n, anonymous ? AnonymousStateChangeReview : AntiforgeryExemptionReview); return; }

        static bool StateChangingAttribute(string name) => name.StartsWith("HttpPost", StringComparison.Ordinal) ||
            name.StartsWith("HttpPut", StringComparison.Ordinal) || name.StartsWith("HttpPatch", StringComparison.Ordinal) || name.StartsWith("HttpDelete", StringComparison.Ordinal);
    }

    private void IdentityInvocation(int n, string function)
    {
        bool changes = function.Contains(".MapPost(") || function.Contains(".MapPut(") || function.Contains(".MapPatch(");
        if (changes && function.EndsWith(".DisableAntiforgery", StringComparison.Ordinal)) IdentityObservation(n, MinimalAntiforgeryExemptionReview);
        if (function.EndsWith(".RequireAntiforgery", StringComparison.Ordinal)) IdentityObservation(n, MinimalAntiforgeryControl);
        if ((changes || function.Contains(".MapDelete(")) && function.EndsWith(".AllowAnonymous", StringComparison.Ordinal)) IdentityObservation(n, MinimalAnonymousStateChangeReview);
        string text = Compact(Text(n));
        if (function.EndsWith(".AllowCredentials", StringComparison.Ordinal))
        {
            if (text.Contains("SetIsOriginAllowed") && (text.Contains("=>true") || text.Contains("=>{returntrue;}"))) IdentityObservation(n, CredentialedCorsReview);
            else if (text.Contains("WithOrigins(") && !text.Contains("AllowAnyOrigin()")) IdentityObservation(n, CredentialedCorsControl);
        }
        if (!text.Contains(".Cookie.")) return;
        bool secure = text.Contains(".Cookie.SecurePolicy=CookieSecurePolicy.Always"), insecure = text.Contains(".Cookie.SecurePolicy=CookieSecurePolicy.None");
        bool httpOnly = text.Contains(".Cookie.HttpOnly=true"), readable = text.Contains(".Cookie.HttpOnly=false");
        bool strict = text.Contains(".Cookie.SameSite=SameSiteMode.Strict"), lax = text.Contains(".Cookie.SameSite=SameSiteMode.Lax");
        if (function.EndsWith(".AddCookie", StringComparison.Ordinal))
        {
            if (insecure || readable) IdentityObservation(n, CookieAuthenticationReview);
            else if (secure && httpOnly && (strict || lax)) IdentityObservation(n, CookieAuthenticationControl);
        }
        if (!function.EndsWith(".AddSession", StringComparison.Ordinal) && !text.Contains("Configure<SessionOptions>(")) return;
        string httpFlag = httpOnly ? "true" : readable ? "false" : "unknown";
        string secureFlag = secure ? "always" : insecure ? "none" : text.Contains(".Cookie.SecurePolicy=CookieSecurePolicy.SameAsRequest") ? "same-as-request" : "unknown";
        string sameSite = strict ? "strict" : lax ? "lax" : text.Contains(".Cookie.SameSite=SameSiteMode.None") ? "none" : "unknown";
        var rule = httpFlag == "false" || secureFlag == "none" ? SessionCookiePolicyRisk :
            httpOnly && secure && (strict || lax) ? SessionCookiePolicyControl : SessionCookiePolicyReview;
        IdentityObservation(n, rule, [.. rule.Tags, "http-only:" + httpFlag, "secure-policy:" + secureFlag, "same-site:" + sameSite,
            "unspecified-settings-retain-framework-defaults", "needs-verification"]);
    }
}
