namespace Mehscan;

internal sealed partial class JavaDocument
{
    private static readonly string[] ApacheBuilders = ["org.apache.http.impl.client.HttpClientBuilder", "org.apache.hc.client5.http.impl.classic.HttpClientBuilder",
        "org.apache.http.conn.ssl.SSLConnectionSocketFactory", "org.apache.hc.client5.http.ssl.SSLConnectionSocketFactoryBuilder"];
    private static readonly string[] ApacheNoopVerifier = ["org.apache.http.conn.ssl.NoopHostnameVerifier", "org.apache.hc.client5.http.ssl.NoopHostnameVerifier"];
    private static readonly string[] ApacheDefaultVerifier = ["org.apache.http.conn.ssl.DefaultHostnameVerifier", "org.apache.hc.client5.http.ssl.DefaultHostnameVerifier"];
    private static readonly string[] ApacheTrustAll = ["org.apache.http.conn.ssl.TrustAllStrategy", "org.apache.hc.client5.http.ssl.TrustAllStrategy"];
    private const string HttpsConnection = "javax.net.ssl.HttpsURLConnection";
    private const string OkHttpBuilderType = "okhttp3.OkHttpClient.Builder";
    private const string HostnameVerifierType = "javax.net.ssl.HostnameVerifier";
    private static readonly string[] AlwaysAcceptsHostnameTags = ["tls", "hostname-verification", "always-true-callback"];

    private bool LinkHostnameVerifier(int call, RuleDefinition rule, Dictionary<string, int> operands)
    {
        if (Args(call) is not [int verifier]) return false;
        verifier = Unwrap(verifier);
        if (Lookup(verifier) is not { IsField: false } binding || !Stable(binding, verifier) ||
            !TypeMatches(Text(binding.Type), HostnameVerifierType, binding.Type) || !AcceptsAny(binding.Value)) return false;

        var callback = Tls(binding.Value, "hostname-verifier-always-accepts", "security_configuration", AlwaysAcceptsHostnameTags);
        if (callback == null) return false;
        Add(call, rule.Id, "resource", rule.Capability, operands, rule.Cwe, rule.Tags, rule.Confidence,
            AstGrepEngine, version: rule.Version, related: [callback.Id]);
        return true;
    }

    private void CollectTlsPolicy()
    {
        foreach (int n in operations)
        {
            if (Kind(n) == "object_creation_expression")
            {
                TlsConstructor(n);
                continue;
            }
            string operation = Operation(n);
            if (operation is not ("setHostnameVerifier" or "setDefaultHostnameVerifier" or "setSSLHostnameVerifier" or "loadTrustMaterial" or "disableRedirectHandling") || !Valid(n)) continue;
            int receiver = Receiver(n);
            bool apache = ApacheReceiver(receiver) || InstanceAny(receiver, ApacheBuilders) || ApacheBuilder(receiver);
            if (operation == "disableRedirectHandling" && apache)
                Add(n, "java-apache-redirect-disabled-control", "validation", "url_destination_validation", [], ["CWE-918"],
                    ["http", "ssrf", "redirect", "disabled"], "high", NetworkEngine);
            else if (operation is "setHostnameVerifier" or "setDefaultHostnameVerifier" or "setSSLHostnameVerifier")
            {
                if (!(apache || Instance(receiver, HttpsConnection) || StaticCall(n, HttpsConnection)) || Args(n) is not [int verifier]) continue;
                if (AcceptsAny(verifier))
                    Tls(n, "hostname-verifier-always-accepts", "security_configuration", AlwaysAcceptsHostnameTags);
                else if (apache && ApacheNoopVerifier.Any(type => IsConstant(verifier, type, "INSTANCE") || Instance(verifier, type)))
                    Tls(n, "apache-hostname-verification-disabled", "security_configuration", ["tls", "hostname-verification", "disabled", "apache-http-client"]);
                else if (apache && InstanceAny(verifier, ApacheDefaultVerifier))
                    Tls(n, "apache-default-hostname-verifier-control", "validation", ["tls", "hostname-verification", "default-verifier"]);
            }
            else if (operation == "loadTrustMaterial" && ApacheSslBuilder(receiver) && Args(n) is [.., int policy])
            {
                if (AcceptsAny(policy))
                    Tls(n, "apache-trust-strategy-always-accepts", "security_configuration", ["tls", "certificate-validation", "always-true-callback"]);
                else if (ApacheTrustAll.Any(type => IsConstant(policy, type, "INSTANCE") || Instance(policy, type)))
                    Tls(n, "apache-trust-all-certificates", "security_configuration", ["tls", "certificate-validation", "trust-all", "apache-http-client"]);
            }
        }
        foreach (int method in methods)
        {
            if (FieldText(method, "name") != "checkServerTrusted" || Kind(Field(method, "body")) != "block" || Named(Field(method, "body")).Any()) continue;
            int owner = Ancestor(method, TypeDeclaration);
            int anonymous = Ancestor(method, kind => kind == "object_creation_expression");
            if (TypeMatches(FieldText(anonymous, "type"), "javax.net.ssl.X509TrustManager", method) ||
                Named(owner).Where(n => Kind(n) == "super_interfaces").SelectMany(n => Named(n)).SelectMany(n => Named(n))
                    .Any(n => TypeMatches(Text(n), "javax.net.ssl.X509TrustManager", n)))
                Tls(method, "x509-trust-manager-empty-server-check", "security_configuration", ["tls", "certificate-validation", "empty-server-check"]);
        }
        foreach (var binding in bindings.Values.SelectMany(items => items))
        {
            int callback = binding.Value;
            if (!Valid(callback) || !AcceptsAny(callback)) continue;
            string type = Text(binding.Type);
            if (TypeMatches(type, HostnameVerifierType, callback))
                Tls(callback, "hostname-verifier-always-accepts", "security_configuration", AlwaysAcceptsHostnameTags);
            else if (TypeMatches(type, "org.apache.http.ssl.TrustStrategy", callback) || TypeMatches(type, "org.apache.hc.core5.ssl.TrustStrategy", callback))
                Tls(callback, "apache-trust-strategy-always-accepts", "security_configuration", ["tls", "certificate-validation", "always-true-callback"]);
        }
    }

    private void TlsConstructor(int n)
    {
        if (!Valid(n)) return;
        string type = FieldText(n, "type");
        if (TypeAny(type, ApacheDefaultVerifier, n))
            Tls(n, "apache-default-hostname-verifier-control", "validation", ["tls", "hostname-verification", "default-verifier"]);
        else if (TypeAny(type, ApacheTrustAll, n))
            Tls(n, "apache-trust-all-certificates", "security_configuration", ["tls", "certificate-validation", "trust-all", "apache-http-client"]);
        else if (TypeMatches(type, "org.apache.http.conn.ssl.SSLConnectionSocketFactory", n) && Args(n) is [.., int verifier] &&
            ApacheNoopVerifier.Any(candidate => IsConstant(verifier, candidate, "INSTANCE") || Instance(verifier, candidate)))
            Tls(n, "apache-hostname-verification-disabled", "security_configuration", ["tls", "hostname-verification", "disabled", "apache-http-client"]);
    }

    private bool ApacheBuilder(int n) => Operation(n) is "custom" or "create" &&
        (StaticCall(n, "org.apache.http.impl.client.HttpClients") || StaticCall(n, "org.apache.http.impl.client.HttpClientBuilder") ||
         StaticCall(n, "org.apache.hc.client5.http.impl.classic.HttpClients") || StaticCall(n, "org.apache.hc.client5.http.impl.classic.HttpClientBuilder") ||
         StaticCall(n, "org.apache.hc.client5.http.ssl.SSLConnectionSocketFactoryBuilder"));

    private bool ApacheSslBuilder(int n) => Instance(n, "org.apache.http.ssl.SSLContextBuilder") || Instance(n, "org.apache.hc.core5.ssl.SSLContextBuilder") ||
        Operation(n) is "custom" or "create" && (StaticCall(n, "org.apache.http.ssl.SSLContextBuilder") || StaticCall(n, "org.apache.http.ssl.SSLContexts") ||
            StaticCall(n, "org.apache.hc.core5.ssl.SSLContextBuilder") || StaticCall(n, "org.apache.hc.core5.ssl.SSLContexts"));

    private bool AcceptsAny(int n)
    {
        if (Kind(n) != "lambda_expression") return false;
        int result = Field(n, "body");
        if (Kind(result) == "block" && Named(result).Take(2).ToArray() is [int ret] && Kind(ret) == "return_statement")
            result = Named(ret).FirstOrDefault(-1);
        return Literal(result).Value is BooleanLiteral { Value: true };
    }

    private JavaEvidence? Tls(int n, string rule, string kind, string[] tags) =>
        Add(n, "java-" + rule, kind, "tls_configuration", [], ["CWE-295"], tags, "high", NetworkEngine);
}
