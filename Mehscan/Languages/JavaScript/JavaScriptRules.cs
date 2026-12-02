using AstGrep;

namespace Mehscan;

internal static partial class JavaScriptAnalysis
{
    internal static bool TryResolveParameterCapture(SyntaxTree tree, RulePattern rule, Pattern.Matcher matcher,
        out (string Variable, int Node)? capture)
    {
        capture = null;
        if (!rule.Captures.TryGetValue("parameters", out var variable) || variable != "SEQUELIZE_OPTIONS") return true;

        int parameters = SequelizeBoundParameters(tree, matcher.CaptureFirstNode(variable) ?? -1);
        if (parameters < 0) return false;
        capture = (variable, parameters);
        return true;
    }

    private static int SequelizeBoundParameters(SyntaxTree tree, int options)
    {
        if (options < 0 || tree.KindName(options) != "object") return -1;
        int bind = -1, replacements = -1;
        foreach (int child in tree.Children(options))
        {
            if (!tree[child].Named || tree[child].Extra) continue;
            var (key, value) = tree.KindName(child) switch
            {
                "pair" => (tree.Field(child, "key"), tree.Field(child, "value")),
                "shorthand_property_identifier" => (child, child),
                "method_definition" => (tree.Field(child, "name"), -1),
                _ => (-1, -1)
            };
            if (key < 0 || tree.KindName(key) is not ("property_identifier" or "shorthand_property_identifier" or "string" or "number") ||
                tree.Text(key).Contains((byte)'\\'))
            {
                // An unknown or spread key can replace either earlier binding.
                bind = replacements = -1;
                continue;
            }
            var name = tree.Text(key);
            if (name.SequenceEqual("bind"u8) || name.SequenceEqual("'bind'"u8) || name.SequenceEqual("\"bind\""u8)) bind = value;
            if (name.SequenceEqual("replacements"u8) || name.SequenceEqual("'replacements'"u8) || name.SequenceEqual("\"replacements\""u8)) replacements = value;
        }
        return (bind, replacements) switch { (< 0, _) => replacements, (_, < 0) => bind, _ => Math.Min(bind, replacements) };
    }

    private static IEnumerable<string> ProceduralRules(Language language)
    {
        string[] shared = ["dao-request-parameter", "dao-password-material", "xxe-parser-summary", "angular-rxjs-stored-source", "async-continuation-request-source", "archive-entry-path", "archive-raw-path-write", "forwarded-file-parameter", "express-file-delivery", "poison-null-byte-send-file", "express-raw-body", "sequelize-duplicate-key-mutation",
            "express-query-field-selection", "dynamic-sensitive-response-field", "express-pug-layout-filesystem-read", "nextjs-client-controlled-financial-amount-review", "nextjs-authoritative-financial-value-binding-control", "nextjs-explicit-state-transition-control",
            "nextjs-client-controlled-state-transition-review", "nextjs-atomic-shared-state-limit-control", "nextjs-read-check-write-race-review", "stored-user-content", "stored-subtitle-content", "fixed-format-transform", "mongodb-where-query", "graphql-resolver-argument-source", "nextjs-route-authorization-review", "nextjs-client-controlled-privilege-assignment", "nextjs-middleware-auth-coverage-review",
            "nextjs-distinct-login-response-review", "nextjs-literal-default-credential", "nextjs-reset-token-response", "manual-jwt-weak-fallback-secret",
            "manual-jwt-without-expiry", "manual-jwt-alg-none-acceptance", "model-tool-input", "unbounded-coupon-operation", "totp-secret-source", "plaintext-totp-storage", "generated-crud-review",
            "public-directory-index-review", "public-metrics-route-review", "registration-rejection-fallthrough-review", "knowledge-based-password-recovery-review", "prototype-key-request-value", "prototype-pollution-dynamic-write", "nosql-request-value", "nosql-query-selector",
            "mass-assignment-request-body", "mass-assignment-sensitive-model", "generated-resource-request-body", "generated-resource-mass-assignment", "nextauth-middleware-token-guard", "nextauth-hardcoded-credentials", "reset-token-consumed", "reset-token", "reusable-reset-token", "cookie-credential", "auth-cookie-missing-secure",
            "auth-cookie-missing-http-only", "auth-cookie-missing-same-site", "auth-cookie-hardened", "session-token", "session-map-without-invalidation",
            "forwarded-client-address", "spoofable-rate-limit-key", "jwt-expiry", "jwt-without-expiry", "jwt-signing-algorithm", "hardcoded-jwt-key",
            "jwt-hardcoded-signing-key", "jwt-algorithm-allowlist", "jwt-verification-context", "unverified-jwt-token", "jwt-decode-as-identity",
            "csrf-protection", "cookie-authentication", "cookie-authenticated-state-change", "request-origin", "permissive-cors-policy", "cors-origin-allowlist", "cors-wildcard-without-credentials", "password-change-authority", "password-change-request-value", "password-change-without-reauthentication",
            "password-material", "password-kdf-configuration", "password-storage-review", "nextjs-pages-ssr-entrypoint", "nextjs-pages-ssr-request-source", "nextjs-relative-redirect-control",
            "nextjs-whole-body-persistence", "nextjs-response-redirect", "nextjs-response-html-output", "nextjs-web-file-uploaded-path", "filesystem-read", "filesystem-write", "mysql-query", "mysql-parameterization-control", "postgres-js-unsafe-query",
            "parameter-sink-summary", "parameter-return-request-source", "serverless-http-entrypoint", "serverless-request-source",
            "extended-nosql-command", "extended-nosql-dispatch", "extended-sql-query", "extended-nosql-query",
            "browser-message-source", "browser-socket-message-source", "browser-wildcard-message-send", "browser-credentialed-request",
            "browser-decoded-storage-source", "browser-http-response-source", "browser-url-attribute-output", "react-response-state-source", "react-url-attribute-output",
            "browser-message-origin-validation", "fastify-http-entrypoint", "fastify-route-schema", "fastify-route-pre-handler",
            "fastify-request-data", "fastify-uploaded-file", "fastify-reply-html-output", "fastify-reply-redirect", "fastify-reply-content-type",
            "fastify-reply-header-output", "fastify-reply-file", "fastify-lifecycle-guard", "fastify-helmet-registration", "fastify-cors-registration",
            "fastify-multipart-registration", "fastify-cookie-session-registration", "fastify-rate-limit-registration"];
        string[] typed = ["express-typed-request-data", "express-uploaded-file-content", "express-uploaded-file-path", "express-file-upload",
            "express-request-binding-source", "nestjs-http-entrypoint", "nestjs-request-parameter", "nestjs-use-guards", "nestjs-validation-pipe",
            "nestjs-global-validation-pipe", "nestjs-response-redirect", "nestjs-response-html-output"];
        string[] js = ["aws-dynamodb-operation", "aws-s3-object-operation", "aws-s3-public-object-acl", "lambda-stack-trace-response",
            "lambda-redirect-response", "ejs-credential-material-source"];
        string prefix = language.ToString().ToLowerInvariant() + "-";
        return shared.Concat(JavaScriptDocument.BrowserRules).Concat(language == Language.Javascript ? js : typed).Select(s => prefix + s);
    }

    internal static string Family(string id) => id[(id.IndexOf('-') + 1)..];

    private static bool SupportsRule(string id) => Family(id) is
        "libxml2-xxe-parser" or "html-encoding" or "angular-route-data" or "angular-html-trust-bypass" or "database-query" or "sql-parameterization" or
        "sequelize-resource-access" or "sequelize-primary-key-resource-access" or "http-request-data" or "http-entrypoint" or "html-output" or "http-redirect" or "redirect-destination-validation" or
        "url-parsing" or "url-destination-validation" or "path-canonicalization" or "path-containment-check" or
        "file-upload-source" or "uploaded-file-content" or "uploaded-file-path" or "uploaded-filename-validation" or
        "dynamic-code" or "dynamic-code-restriction" or "yaml-deserialization" or "deserialization-restriction" or
        "outbound-http" or "child-process" or "process-argument-separation" or "node-serialize-deserialization" or
        "hash-algorithm-selection" or "passport-authentication" or "acl-authorization" or
        "cookie-secure-flag" or "cookie-httponly-flag" or "tls-reject-unauthorized" or "jwt-token-generation";
}
