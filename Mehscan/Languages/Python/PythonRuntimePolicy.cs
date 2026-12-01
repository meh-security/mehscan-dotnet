namespace Mehscan;

internal sealed partial class PythonDocument
{
    internal const string RuntimePolicyResearch = "python-effective-runtime-policy";
    internal const string HardcodedSigningKey = "python-jwt-hardcoded-signing-key";
    private static readonly RuleDefinition JwtKey = Policy(HardcodedSigningKey, "authentication", "CWE-321", reviewRuntime: false);
    private static readonly RuleDefinition JwtSignature = Policy("python-jwt-unverified-decode", "authentication", "CWE-347");
    private static readonly RuleDefinition JwtExpiration = Policy("python-jwt-expiration-validation-disabled", "authentication", "CWE-613");
    private static readonly RuleDefinition JwtClaims = Policy("python-jwt-identity-claim-validation-disabled", "authentication", "CWE-287");
    private static readonly RuleDefinition JwtLifetime = Policy("python-jwt-token-without-expiry-review", "authentication", "CWE-613");
    private static readonly RuleDefinition JwtValidation = Policy("python-jwt-signature-validation-control", "authentication");
    private static readonly RuleDefinition DjangoDebug = Policy("python-django-debug-enabled", "http_request_handling", "CWE-489");
    private static readonly RuleDefinition DjangoAllowedHosts = Policy("python-django-wildcard-allowed-hosts-review", "http_request_handling", "CWE-346");
    private static readonly RuleDefinition DjangoCors = Policy("python-django-cors-all-origins-review", "cors_configuration", "CWE-942");
    private static readonly RuleDefinition DjangoCsrf = Policy("python-django-csrf-middleware-control", "authorization");
    private static readonly RuleDefinition DjangoCsrfMissing = Policy("python-django-csrf-middleware-not-observed-review", "authorization", "CWE-352");
    private static readonly RuleDefinition DjangoDrf = Policy("python-drf-default-permission-control", "authorization");
    private static readonly RuleDefinition DjangoDrfPublic = Policy("python-drf-default-allow-any-review", "authorization", "CWE-862");
    private static readonly RuleDefinition DjangoSecureRedirect = Policy("python-django-https-redirect-control", "tls_configuration");
    private static readonly RuleDefinition DjangoRedirectDisabled = Policy("python-django-https-redirect-review", "tls_configuration", "CWE-319");
    private static readonly RuleDefinition DjangoProxy = Policy("python-django-proxy-ssl-header-review", "http_request_handling", "CWE-346");
    private static readonly RuleDefinition DjangoSameSite = Policy("python-django-cookie-samesite-control", "cookie_configuration");
    private static readonly RuleDefinition DjangoCrossSite = Policy("python-django-cookie-samesite-none-review", "cookie_configuration", "CWE-1275");
    private static readonly RuleDefinition DjangoCookieControl = Policy("python-django-cookie-flag-control", "cookie_configuration");
    private static readonly RuleDefinition DjangoCookieDisabled = Policy("python-django-cookie-flag-disabled", "cookie_configuration", "CWE-614");
    private static readonly RuleDefinition FlaskDebug = Policy("python-flask-debug-server-review", "http_request_handling", "CWE-489");
    private static readonly RuleDefinition FlaskCookieControl = Policy("python-flask-session-cookie-control", "cookie_configuration");
    private static readonly RuleDefinition FlaskCookieDisabled = Policy("python-flask-session-cookie-flags-review", "cookie_configuration", "CWE-614");
    private static readonly RuleDefinition CsrfExemption = Policy("python-django-csrf-exempt-handler", "authorization", "CWE-352");

    private static RuleDefinition Policy(string id, string capability, string? cwe = null, bool reviewRuntime = true) =>
        new(id, cwe == null ? "validation" : "security_configuration", capability, "high", 1,
            cwe == null ? [] : [cwe], cwe != null && reviewRuntime ? [RuntimePolicyResearch] : [], []);

    private void AddIdentityPolicy(int call, ResolvedSymbol symbol, List<PythonEvidence> evidence)
    {
        if (symbol.Canonical is not ("jwt.decode" or "jwt.api_jwt.decode" or "jwt.encode" or "jwt.api_jwt.encode") || !Valid(call)) return;
        switch (symbol.Canonical)
        {
            case "jwt.decode" or "jwt.api_jwt.decode":
                var decode = Args(call);
                int token = decode.Operand(0, "jwt");
                if (token < 0) return;
                int options = decode.Operand(3, "options");
                if (DictionaryItems(options) is {} flags)
                {
                    AddDisabledFlag(JwtSignature, "verify_signature");
                    AddDisabledFlag(JwtExpiration, "verify_exp");
                    AddDisabledFlag(JwtClaims, "verify_aud");
                    if (!flags.TryGetValue("verify_aud", out int audience) || Kind(StableValue(audience)) != "false")
                        AddDisabledFlag(JwtClaims, "verify_iss");
                    void AddDisabledFlag(RuleDefinition rule, string flag)
                    {
                        if (flags.TryGetValue(flag, out int value) && Kind(StableValue(value)) == "false")
                            evidence.Add(Observe(rule, call, Locate(call), new() { ["token"] = token, ["verification"] = value },
                                [.. rule.Tags, flag + ":disabled"], null, symbol));
                    }
                }
                bool signatureEnabled = !decode.OpaqueKeywords && decode.FixedPositionalCount &&
                    (options < 0 && !decode.HasKeyword("options") && decode.PositionalCount <= 3 || DictionaryItems(options) is {} parsed &&
                        (!parsed.TryGetValue("verify_signature", out int signature) || Kind(StableValue(signature)) == "true"));
                int algorithms = decode.Operand(2, "algorithms");
                if (signatureEnabled && LiteralStrings(algorithms) is { Length: > 0 } allowed &&
                    allowed.All(value => !value.Equals("none", StringComparison.OrdinalIgnoreCase)))
                    evidence.Add(Observe(JwtValidation, call, Locate(call), new() { ["token"] = token, ["algorithms"] = algorithms },
                        ["jwt", "algorithm-allowlist"], null, symbol));
                break;
            case "jwt.encode" or "jwt.api_jwt.encode":
                var encode = Args(call);
                int payload = encode.Operand(0, "payload");
                if (payload < 0) return;
                if (DictionaryItems(payload) is { } claims && !claims.ContainsKey("exp"))
                    evidence.Add(Observe(JwtLifetime, call, Locate(call), new() { ["claims"] = payload }, JwtLifetime.Tags, null, symbol));
                int key = StableValue(encode.Operand(1, "key"));
                if (String(key) is { Length: > 0 })
                {
                    var signing = Observe(JwtKey, call, Locate(call), new(), ["jwt", "hardcoded-key"], null, symbol);
                    evidence.Add(signing with { Captures = new() { ["signing_key"] = new("<redacted security-sensitive literal>", Locate(key)) } });
                }
                break;
        }
    }

    private void AddFrameworkRuntimePolicy(PythonProject project, List<PythonEvidence> evidence)
    {
        if (System.IO.Path.GetFileName(Path) == "settings.py") AddDjangoSettings(evidence);
        if (!routeObjects.Values.Any(route => route.Framework == "flask" && route.Root)) return;
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            if (Kind(function) != "attribute" || MemberWritten(function) || Name(function, "attribute") != "run" ||
                RouteReceiver(Field(function, "object"), project) is not { Framework: "flask", Root: true } || !Valid(call)) continue;
            int debug = Args(call).Operand(2, "debug");
            if (Kind(StableValue(debug)) == "true")
                evidence.Add(Observe(FlaskDebug, call, Locate(call), new() { ["debug"] = debug }, FlaskDebug.Tags, null, null));
        }
        if (source.Bytes.AsSpan().IndexOf("SESSION_COOKIE_"u8) < 0) return;
        for (int assignment = 1; assignment < tree.Count; assignment++)
        {
            if (Kind(assignment) != "assignment" || !AtModuleTop(assignment) || !Valid(assignment)) continue;
            int left = Field(assignment, "left"), value = Field(assignment, "right");
            if (Kind(left) != "subscript" || String(Field(left, "subscript")) is not {} setting) continue;
            int config = Field(left, "value");
            if (Kind(config) != "attribute" || Name(config, "attribute") != "config" || MemberWritten(config) ||
                RouteReceiver(Field(config, "object"), project) is not { Framework: "flask", Root: true }) continue;
            if (setting is "SESSION_COOKIE_SECURE" or "SESSION_COOKIE_HTTPONLY")
                AddCookieSetting(assignment, value, setting, FlaskCookieControl, FlaskCookieDisabled, evidence);
        }
    }

    private void AddDecoratorEvidence(IReadOnlyDictionary<string, RuleDefinition> definitions, List<PythonEvidence> evidence)
    {
        foreach (var (handler, registrations) in routedHandlers)
        foreach (int decorator in Decorators(handler))
        {
            var (canonical, value) = DecoratorIdentity(decorator, bindingModules);
            if (!Valid(decorator)) continue;
            string? id = canonical switch
            {
                "django.contrib.auth.decorators.login_required" or "flask_login.login_required" or "flask_login.utils.login_required" =>
                    "python-login-required-authentication",
                "django.contrib.auth.decorators.permission_required" or "rest_framework.decorators.permission_classes" =>
                    "python-permission-required-authorization",
                _ => null
            };
            if (id == null && canonical != "django.views.decorators.csrf.csrf_exempt") continue;
            var rule = id == null ? CsrfExemption : definitions[id];
            Dictionary<string, int> operands = [];
            if (Kind(value) == "call" && Args(value).Operand(0, null) is >= 0 and var policy) operands["policy"] = policy;
            evidence.Add(Observe(rule, decorator, Locate(decorator), operands, rule.Tags, RouteBindingFacts(registrations), null) with
            {
                EnclosingSymbol = Name(handler, "name"),
            });
        }
    }

    private void AddDjangoSettings(List<PythonEvidence> evidence)
    {
        // A settings filename is shared by many applications. Require a Django configuration surface.
        if (!initializers.ContainsKey((0, "INSTALLED_APPS")) && !initializers.ContainsKey((0, "MIDDLEWARE")) &&
            !initializers.ContainsKey((0, "ROOT_URLCONF")) && !initializers.ContainsKey((0, "REST_FRAMEWORK"))) return;
        bool credentialedCors = initializers.TryGetValue((0, "CORS_ALLOW_CREDENTIALS"), out var credentialed) &&
            AtModuleTop(credentialed.Site) && Kind(StableValue(credentialed.Value)) == "true";
        foreach (var (key, assignment) in initializers)
        {
            if (key.Scope != 0 || !AtModuleTop(assignment.Site)) continue;
            string setting = key.Name;
            int value = StableValue(assignment.Value);
            string kind = Kind(value);
            var rule = setting switch
            {
                "DEBUG" when kind == "true" => DjangoDebug,
                "ALLOWED_HOSTS" when LiteralStrings(value) is {} hosts && hosts.Contains("*") => DjangoAllowedHosts,
                "CORS_ALLOW_ALL_ORIGINS" or "CORS_ORIGIN_ALLOW_ALL" when kind == "true" => DjangoCors,
                "MIDDLEWARE" when LiteralStrings(value) is {} middleware => middleware.Contains("django.middleware.csrf.CsrfViewMiddleware") ? DjangoCsrf : DjangoCsrfMissing,
                "REST_FRAMEWORK" when DictionaryItems(value) is {} policy => DrfSetting(policy),
                "SECURE_SSL_REDIRECT" when kind is "true" or "false" => kind == "true" ? DjangoSecureRedirect : DjangoRedirectDisabled,
                "SECURE_PROXY_SSL_HEADER" when LiteralStrings(value) is { Length: 2 } => DjangoProxy,
                "SESSION_COOKIE_SAMESITE" or "CSRF_COOKIE_SAMESITE" when kind == "none" || String(value) == "None" => DjangoCrossSite,
                "SESSION_COOKIE_SAMESITE" or "CSRF_COOKIE_SAMESITE" when String(value) is "Lax" or "Strict" => DjangoSameSite,
                _ => null
            };
            if (rule != null)
            {
                var tags = rule == DjangoCors && credentialedCors ? new[] { "credentials-enabled", RuntimePolicyResearch } : rule.Tags;
                evidence.Add(Observe(rule, assignment.Value, Locate(assignment.Value), new()
                {
                    ["value"] = assignment.Value, ["setting"] = Field(assignment.Site, "left")
                }, [.. tags, "django"], null, null));
            }
            else if (setting is "SESSION_COOKIE_SECURE" or "CSRF_COOKIE_SECURE" or "SESSION_COOKIE_HTTPONLY" or "CSRF_COOKIE_HTTPONLY")
                AddCookieSetting(assignment.Site, assignment.Value, setting, DjangoCookieControl, DjangoCookieDisabled, evidence);
        }
    }

    private RuleDefinition? DrfSetting(Dictionary<string, int> policy)
    {
        if (!policy.TryGetValue("DEFAULT_PERMISSION_CLASSES", out int value)) return DjangoDrfPublic;
        if (LiteralStrings(value) is not {} permissions) return null;
        if (permissions.Length == 0 || permissions.All(item => item == "rest_framework.permissions.AllowAny")) return DjangoDrfPublic;
        return permissions.Any(item => item is "rest_framework.permissions.IsAuthenticated" or "rest_framework.permissions.IsAdminUser") ? DjangoDrf : null;
    }

    private void AddCookieSetting(int assignment, int value, string setting, RuleDefinition control, RuleDefinition disabled, List<PythonEvidence> evidence)
    {
        string flag = Kind(StableValue(value));
        if (flag is not ("true" or "false")) return;
        bool httpOnly = setting.EndsWith("_HTTPONLY", StringComparison.Ordinal);
        var rule = flag == "true" ? control : httpOnly ? disabled with { Cwe = ["CWE-1004"] } : disabled;
        evidence.Add(Observe(rule, value, Locate(value), new()
        {
            [httpOnly ? "http_only" : "secure"] = value, ["setting"] = Field(assignment, "left")
        }, [.. rule.Tags, "cookie"], null, null));
    }

}
