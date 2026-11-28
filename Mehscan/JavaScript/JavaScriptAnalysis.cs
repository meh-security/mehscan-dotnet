using AstGrep;

namespace Mehscan;

internal sealed record JavaScriptEvidence(string Id, string RuleId, string Kind, string Capability, Location Location,
    string? EnclosingSymbol, Dictionary<string, SourceMatch>? Captures, string[]? CweCandidates, string[] Tags,
    string Confidence, EvidenceProvenance Provenance, JavaScriptContext Context, DotnetSymbol? SymbolResolution, string[]? RelatedEvidence = null) : EvidenceItem;
internal sealed record JavaScriptContext(bool Comment, Reachability Reachability, Availability Availability,
    Dictionary<string, LiteralFact>? Literals, string? RuntimeEnvironment, OperandFact[]? OperandFacts = null, JavaScriptRoute[]? HttpRoutes = null, JavaScriptTransform? ValueTransform = null, ResourcePolicy? ResourcePolicy = null);
internal sealed record JavaScriptTransform(string OutputFormat, int ExactLength, string Algorithm);
internal sealed record JavaScriptResult(EvidenceCoverage Coverage, List<JavaScriptEvidence> Evidence, List<DirectPath> Paths);

internal static class JavaScriptAnalysis
{
    internal static bool Supports(Language? language) => language is Language.Javascript or Language.Typescript or Language.Tsx;

    internal static JavaScriptResult[] Scan(SourceFile[] files, List<SourceFile> discovered, ImpactScope? scope, bool includeTests, int jobs, ScanProfile? profile, out string[] ruleIds, out string[] diagnostics)
    {
        diagnostics = [];
        if (files.Length == 0) { ruleIds = []; return []; }
        var selected = files.Select(f => f.Relative).ToHashSet(StringComparer.Ordinal);
        if (scope?.ResultPolicy == "impact_scope") files = discovered.Where(f => Supports(f.Language) || selected.Contains(f.Relative)).ToArray();
        var languages = files.Select(f => f.Language ?? Language.Javascript).ToHashSet();
        if (files.Any(f => VueSfc.Supports(f.Relative))) languages.UnionWith([Language.Javascript, Language.Typescript, Language.Tsx]);
        Dictionary<Language, PatternSet<RulePattern>> catalogs;
        using (profile?.Measure("rule_compilation"))
            catalogs = RuleCatalog.Compile(languages, acceptRule: SupportsRule, includeSymbols: true);
        ruleIds = catalogs.Values.SelectMany(set => set.Items.Select(r => r.Definition.Id))
            .Concat(catalogs.Keys.SelectMany(ProceduralRules)).Distinct().Order(StringComparer.Ordinal).ToArray();
        if (files.Any(f => VueSfc.Supports(f.Relative))) ruleIds = [.. ruleIds, "vue-sfc-static-html-control", "vue-sfc-v-html-output"];
        var changes = scope?.ResultPolicy == "changed_locations" ? scope.ChangedFiles.ToDictionary(c => c.Path, StringComparer.Ordinal) : null;
        var reports = new JavaScriptResult[files.Length];
        var documents = new JavaScriptDocument?[files.Length];
        var workers = new ParallelOptions { MaxDegreeOfParallelism = jobs };
        Parallel.For(0, files.Length, workers, i =>
        {
            var file = files[i];
            var language = file.Language ?? Language.Javascript;
            string label = language.ToString().ToLowerInvariant();
            try
            {
                using var time = profile?.Measure("analysis");
                var source = new SourceText(file, scanInput: true, profile);
                if (!includeTests && language == Language.Javascript && !EjsScripts.Supports(file.Relative) && !VueSfc.Supports(file.Relative))
                {
                    string? reason = Repository.JavascriptAssetReason(file.Relative, "", [], []);
                    if (reason == null && source.Bytes.Length >= 65536)
                    {
                        string text = System.Text.Encoding.UTF8.GetString(source.Bytes);
                        reason = Repository.JavascriptAssetReason(file.Relative, text, source.Bytes, text.Split('\n'));
                        if (reason != null) reason = $"generated or bundled frontend source excluded from SAST ({reason}); available by targeted lookup";
                    }
                    else if (reason != null) reason += "; available by targeted lookup";
                    if (reason != null)
                    {
                        reports[i] = new(new(file.Relative, label, "ignored", 0, reason + "; secret scanning disabled"), [], []);
                        return;
                    }
                }
                if (EjsScripts.Supports(file.Relative))
                {
                    if (EjsScripts.Extract(source.Bytes) is not {} script)
                    {
                        reports[i] = new(new(file.Relative, label, "ignored", 0, "EJS template contains no executable inline JavaScript"), [], []);
                        return;
                    }
                    source = new(file.Relative, script, profile);
                }
                var component = VueSfc.Supports(file.Relative) ? new VueSfc(file.Relative, source) : null;
                if (component != null) { language = component.Language; label = language.ToString().ToLowerInvariant(); }
                SyntaxTree tree;
                using (profile?.Measure("parse_context")) tree = new(language, component?.Script ?? source.Bytes);
                bool failed = ParseErrors.HasUnsupported(tree);
                var doc = new JavaScriptDocument(file.Relative, tree, source);
                doc.Collect(catalogs[language]);
                if (component != null) doc.CollectVue(component);
                documents[i] = doc;
                string? detail = failed ? "parser produced ERROR or missing nodes; retained evidence outside invalid syntax ranges" : component switch
                {
                    { Gaps.Count: > 0 } => string.Join("; ", component.Gaps),
                    not null => "Vue SFC script and raw-HTML directive scan; no full Vue compiler",
                    _ => null
                };
                reports[i] = new(new(file.Relative, label, failed || component?.Gaps.Count > 0 ? "parse_failed" : "scanned", 0, detail), doc.Evidence, doc.Paths);
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                reports[i] = new(new(file.Relative, label, "unreadable", 0, e.Message), [], []);
            }
        });
        var helpers = documents.OfType<JavaScriptDocument>().SelectMany(d => d.Helpers()).ToArray();
        var exports = helpers.Where(h => h.Export.Length > 0).ToLookup(h => (h.Module, h.Export));
        var locals = helpers.ToLookup(h => (h.Module, h.Name));
        var passwordHelpers = documents.OfType<JavaScriptDocument>().SelectMany(d => d.PasswordHelpers()).ToLookup(h => (h.Module, h.Name));
        var callbacks = documents.OfType<JavaScriptDocument>().SelectMany(d => d.BoundaryHelpers()).ToLookup(h => (h.Module, h.Export));
        var transforms = documents.OfType<JavaScriptDocument>().SelectMany(d => d.FixedFormats()).GroupBy(h => (h.Module, h.Export))
            .ToDictionary(g => g.Key, g => g.OrderBy(h => h.Path, StringComparer.Ordinal).Last().Format);
        var models = documents.OfType<JavaScriptDocument>().SelectMany(d => d.ObjectModels()).ToLookup(p => p.Model, p => p.Field, StringComparer.Ordinal);
        string[] sensitiveUserFields = documents.OfType<JavaScriptDocument>().SelectMany(d => d.ObjectModels(disclosure: true))
            .Where(p => p.Model == "User").Select(p => p.Field).Distinct().Order(StringComparer.Ordinal).ToArray();
        bool mongoDriver = documents.OfType<JavaScriptDocument>().Any(d => d.UsesMongoDriver);
        var imports = new JavaScriptImports(discovered);
        var graph = new JavaScriptModuleGraph(imports, documents.OfType<JavaScriptDocument>());
        diagnostics = graph.Diagnostics();
        var wrappers = documents.OfType<JavaScriptDocument>().SelectMany(d => d.RouteWrappers()).ToHashSet();
        var routes = documents.OfType<JavaScriptDocument>().SelectMany(d => d.RouteRegistrations(imports, wrappers)).ToLookup(r => r.Module);
        var uniqueModules = files.GroupBy(f => Path.ChangeExtension(f.Relative, null)).Where(g => g.Count() == 1).Select(g => g.Key).ToHashSet();
        Parallel.For(0, files.Length, workers, i =>
        {
            var doc = documents[i];
            documents[i] = null;
            string path = files[i].Relative;
            if (doc == null || !selected.Contains(path) || changes != null && !changes.ContainsKey(path)) return;
            doc.CollectObjectInput(models, mongoDriver);
            doc.CollectResponseFields(sensitiveUserFields);
            doc.ApplyHelpers(exports, locals, uniqueModules, imports, graph);
            doc.CollectPasswordStorage(passwordHelpers, imports, uniqueModules);
            doc.ApplyRoutes(routes);
            doc.ApplyBoundaries(callbacks, imports, uniqueModules);
            doc.CollectNextPolicy();
            doc.ApplyFixedFormats(transforms, imports);
            doc.Finish();
            if (changes?.GetValueOrDefault(path)?.ChangedLines is { Length: > 0 } lines)
            {
                doc.Paths.RemoveAll(p => !p.Steps.Any(step => Scanner.Overlaps(lines, step.Location)));
                var keep = doc.Paths.SelectMany(p => p.Steps).Select(s => s.EvidenceId).ToHashSet();
                doc.Evidence.RemoveAll(e => !keep.Contains(e.Id) && !Scanner.Overlaps(lines, e.Location));
            }
            reports[i] = reports[i] with { Coverage = reports[i].Coverage with { EvidenceCount = doc.Evidence.Count } };
        });
        return reports.Where(r => selected.Contains(r.Coverage.Path)).ToArray();
    }

    private static IEnumerable<string> ProceduralRules(Language language)
    {
        string[] shared = ["dao-request-parameter", "dao-password-material", "xxe-parser-summary", "angular-rxjs-stored-source", "async-continuation-request-source", "archive-entry-path", "archive-raw-path-write", "forwarded-file-parameter", "poison-null-byte-send-file", "express-raw-body", "sequelize-duplicate-key-mutation",
            "express-query-field-selection", "dynamic-sensitive-response-field", "express-pug-layout-filesystem-read", "nextjs-client-controlled-financial-amount-review", "nextjs-authoritative-financial-value-binding-control", "nextjs-explicit-state-transition-control",
            "nextjs-client-controlled-state-transition-review", "nextjs-atomic-shared-state-limit-control", "nextjs-read-check-write-race-review", "stored-user-content", "stored-subtitle-content", "fixed-format-transform", "mongodb-where-query", "graphql-resolver-argument-source", "nextjs-route-authorization-review", "nextjs-client-controlled-privilege-assignment", "nextjs-middleware-auth-coverage-review",
            "nextjs-distinct-login-response-review", "nextjs-literal-default-credential", "nextjs-reset-token-response", "manual-jwt-weak-fallback-secret",
            "manual-jwt-without-expiry", "manual-jwt-alg-none-acceptance", "model-tool-input", "unbounded-coupon-operation", "totp-secret-source", "plaintext-totp-storage", "generated-crud-review",
            "public-directory-index-review", "public-metrics-route-review", "registration-rejection-fallthrough-review", "knowledge-based-password-recovery-review", "prototype-key-request-value", "prototype-pollution-dynamic-write", "nosql-request-value", "nosql-query-selector",
            "mass-assignment-request-body", "mass-assignment-sensitive-model", "generated-resource-request-body", "generated-resource-mass-assignment", "nextauth-middleware-token-guard", "nextauth-hardcoded-credentials", "reset-token-consumed", "reset-token", "reusable-reset-token", "cookie-credential", "auth-cookie-missing-secure",
            "auth-cookie-missing-http-only", "auth-cookie-missing-same-site", "auth-cookie-hardened", "session-token", "session-map-without-invalidation",
            "forwarded-client-address", "spoofable-rate-limit-key", "jwt-expiry", "jwt-without-expiry", "jwt-signing-algorithm", "hardcoded-jwt-key",
            "jwt-hardcoded-signing-key", "jwt-algorithm-allowlist", "jwt-verification-context", "unverified-jwt-token", "jwt-decode-as-identity",
            "csrf-protection", "cookie-authentication", "cookie-authenticated-state-change", "request-origin", "permissive-cors-policy", "cors-origin-allowlist", "password-change-authority", "password-change-request-value", "password-change-without-reauthentication",
            "password-material", "password-kdf-configuration", "password-storage-review", "nextjs-pages-ssr-entrypoint", "nextjs-pages-ssr-request-source", "nextjs-relative-redirect-control",
            "nextjs-whole-body-persistence", "nextjs-response-redirect", "nextjs-response-html-output", "nextjs-web-file-uploaded-path", "filesystem-read", "filesystem-write", "mysql-query", "mysql-parameterization-control", "postgres-js-unsafe-query",
            "parameter-sink-summary", "parameter-return-request-source", "serverless-http-entrypoint", "serverless-request-source",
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
