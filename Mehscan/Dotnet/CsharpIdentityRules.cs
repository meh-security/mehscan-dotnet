namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private sealed record IdentityRule(string Id, string Kind, string Capability, string[] Cwes, string[] Tags, string Role);
    private static readonly IdentityRule JwtHttpsMetadataDisabled = new("csharp-jwt-https-metadata-disabled", "security_configuration", "authentication", ["CWE-295"],
        ["aspnet-core", "jwt-bearer", "authority-metadata", "https-not-required", "explicit-security-disable", "review-runtime-environment"], "policy");
    private static readonly IdentityRule JwtValidationReview = new("csharp-jwt-validation-review", "security_configuration", "authentication", ["CWE-347", "CWE-613"],
        ["aspnet-core", "jwt-bearer", "token-validation", "disabled-validation", "needs-verification", "verify-identity-provider-and-effective-options"], "policy");
    private static readonly IdentityRule JwtValidationControl = new("csharp-jwt-validation-control", "validation", "authentication", ["CWE-347", "CWE-613"],
        ["aspnet-core", "jwt-bearer", "token-validation", "explicit-validation"], "policy");
    private static readonly IdentityRule CookieAuthenticationReview = new("csharp-cookie-authentication-review", "security_configuration", "cookie_configuration", ["CWE-614", "CWE-1004", "CWE-1275"],
        ["aspnet-core", "authentication-cookie", "browser-boundary", "needs-verification", "verify-tls-proxy-and-cookie-purpose"], "policy");
    private static readonly IdentityRule CookieAuthenticationControl = new("csharp-cookie-authentication-control", "validation", "cookie_configuration", ["CWE-614", "CWE-1004", "CWE-1275"],
        ["aspnet-core", "authentication-cookie", "explicit-browser-controls"], "policy");
    private static readonly IdentityRule AntiforgeryExemptionReview = new("csharp-antiforgery-exemption-review", "security_configuration", "authorization", ["CWE-352"],
        ["aspnet-core", "antiforgery", "state-changing-endpoint", "needs-verification", "verify-cookie-authentication-and-origin-controls"], "policy");
    private static readonly IdentityRule AntiforgeryControl = new("csharp-antiforgery-control", "guard", "authorization", ["CWE-352"],
        ["aspnet-core", "antiforgery", "endpoint-guard"], "policy");
    private static readonly IdentityRule MinimalAntiforgeryExemptionReview = new("csharp-minimal-antiforgery-exemption-review", "security_configuration", "authorization", ["CWE-352"],
        ["aspnet-core", "minimal-api", "antiforgery", "needs-verification", "verify-cookie-authentication-and-origin-controls"], "policy");
    private static readonly IdentityRule MinimalAntiforgeryControl = new("csharp-minimal-antiforgery-control", "guard", "authorization", ["CWE-352"],
        ["aspnet-core", "minimal-api", "antiforgery", "endpoint-guard"], "policy");
    private static readonly IdentityRule CredentialedCorsReview = new("csharp-credentialed-cors-review", "security_configuration", "http_request_handling", ["CWE-942"],
        ["aspnet-core", "cors", "credentials", "arbitrary-origin", "needs-verification", "verify-effective-origin-policy-at-app-or-gateway"], "policy");
    private static readonly IdentityRule CredentialedCorsControl = new("csharp-credentialed-cors-control", "validation", "http_request_handling", ["CWE-942"],
        ["aspnet-core", "cors", "credentials", "explicit-origins"], "policy");
    private static readonly IdentityRule ForwardedHeadersTrustReview = new("csharp-forwarded-headers-trust-review", "security_configuration", "http_request_handling", ["CWE-346"],
        ["aspnet-core", "forwarded-headers", "proxy-trust", "needs-verification", "verify-known-proxies-networks-and-ingress-filtering"], "policy");
    private static readonly IdentityRule ForwardedHeadersTrustControl = new("csharp-forwarded-headers-trust-control", "validation", "http_request_handling", ["CWE-346"],
        ["aspnet-core", "forwarded-headers", "explicit-trusted-proxy"], "policy");
    private static readonly IdentityRule AnonymousStateChangeReview = new("csharp-anonymous-state-change-review", "security_configuration", "authorization", ["CWE-306", "CWE-862"],
        ["aspnet-core", "allow-anonymous", "state-changing-endpoint", "needs-verification", "verify-public-intent-and-operation-authorization"], "policy");
    private static readonly IdentityRule AuthorizeAttributeControl = new("csharp-authorize-attribute-control", "guard", "authorization", ["CWE-862"],
        ["aspnet-core", "authorization", "endpoint-guard"], "policy");
    private static readonly IdentityRule MinimalAnonymousStateChangeReview = new("csharp-minimal-anonymous-state-change-review", "security_configuration", "authorization", ["CWE-306", "CWE-862"],
        ["aspnet-core", "minimal-api", "allow-anonymous", "state-changing-endpoint", "needs-verification", "verify-public-intent-and-operation-authorization"], "policy");
    private static readonly IdentityRule AuthMiddlewareOrderReview = new("csharp-auth-middleware-order-review", "security_configuration", "authentication", ["CWE-306", "CWE-862"],
        ["aspnet-core", "middleware-order", "authentication", "authorization", "needs-verification", "verify-effective-pipeline-and-endpoint-routing"], "pipeline");
    private static readonly IdentityRule AuthMiddlewareOrderControl = new("csharp-auth-middleware-order-control", "validation", "authentication", ["CWE-306", "CWE-862"],
        ["aspnet-core", "middleware-order", "authentication-before-authorization"], "pipeline");
    private static readonly IdentityRule ForwardedHeadersOrderReview = new("csharp-forwarded-headers-order-review", "security_configuration", "http_request_handling", ["CWE-346"],
        ["aspnet-core", "forwarded-headers", "middleware-order", "needs-verification", "verify-proxy-derived-values-before-security-consumers"], "pipeline");
    private static readonly IdentityRule FallbackAuthorizationControl = new("csharp-fallback-authorization-control", "guard", "authorization", ["CWE-862"],
        ["aspnet-core", "authorization", "fallback-policy", "authenticated-user-required"], "policy");
    private static readonly IdentityRule NullFallbackAuthorizationReview = new("csharp-null-fallback-authorization-review", "security_configuration", "authorization", ["CWE-862"],
        ["aspnet-core", "authorization", "fallback-policy", "needs-verification", "verify-default-deny-and-endpoint-coverage"], "policy");
    private static readonly IdentityRule DefaultAuthorizationControl = new("csharp-default-authorization-control", "guard", "authorization", ["CWE-862"],
        ["aspnet-core", "authorization", "default-policy", "authenticated-user-required"], "policy");
    private static readonly IdentityRule NullDefaultAuthorizationReview = new("csharp-null-default-authorization-review", "security_configuration", "authorization", ["CWE-862"],
        ["aspnet-core", "authorization", "default-policy", "needs-verification", "verify-default-deny-and-endpoint-coverage"], "policy");
    private static readonly IdentityRule SessionCookiePolicyRisk = new("csharp-session-cookie-policy-risk", "security_configuration", "cookie_configuration", ["CWE-614", "CWE-1004", "CWE-1275"],
        ["aspnet-core", "session-cookie", "recommendation:fix-application"], "policy");
    private static readonly IdentityRule SessionCookiePolicyControl = new("csharp-session-cookie-policy-control", "validation", "cookie_configuration", ["CWE-614", "CWE-1004", "CWE-1275"],
        ["aspnet-core", "session-cookie", "recommendation:control-present"], "policy");
    private static readonly IdentityRule SessionCookiePolicyReview = new("csharp-session-cookie-policy-review", "security_configuration", "cookie_configuration", ["CWE-614", "CWE-1004", "CWE-1275"],
        ["aspnet-core", "session-cookie", "recommendation:review-policy"], "policy");

    public static readonly string[] IdentityRuleIds = new IdentityRule[]
    {
        JwtHttpsMetadataDisabled, JwtValidationReview, JwtValidationControl,
        CookieAuthenticationReview, CookieAuthenticationControl, AntiforgeryExemptionReview,
        AntiforgeryControl, MinimalAntiforgeryExemptionReview, MinimalAntiforgeryControl,
        CredentialedCorsReview, CredentialedCorsControl, ForwardedHeadersTrustReview,
        ForwardedHeadersTrustControl, AnonymousStateChangeReview, AuthorizeAttributeControl,
        MinimalAnonymousStateChangeReview, AuthMiddlewareOrderReview, AuthMiddlewareOrderControl,
        ForwardedHeadersOrderReview, FallbackAuthorizationControl, NullFallbackAuthorizationReview,
        DefaultAuthorizationControl, NullDefaultAuthorizationReview, SessionCookiePolicyRisk,
        SessionCookiePolicyControl, SessionCookiePolicyReview,
    }.Select(rule => rule.Id).ToArray();
}
