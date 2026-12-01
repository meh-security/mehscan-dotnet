using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonRuntimePolicyTests
{
    [Fact]
    public void RetainsBoundRuntimeTlsFlagsForComprehensiveReview()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("tls.py", """
            from requests import Session as Transport
            from ssl import create_default_context, CERT_REQUIRED

            def configure(configuration, other):
                with Transport() as session:
                    session.verify = configuration["peer_verification"]
                    session.verify = "trusted/internal-ca.pem"
                    session.verify = False
                    session.verify = True
                    session.verify: bool
                context = create_default_context()
                context.check_hostname = configuration["hostname_verification"]
                context.verify_mode = CERT_REQUIRED
                other.verify = False
            """);
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var value = ReviewBundles.InventoryList(inventory, new(Selection: "value", Capability: "tls_configuration"));
        var full = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive", Capability: "tls_configuration", Grouping: "implementation"));
        Assert.Equal(1, (int)value["matching_count"]!);
        Assert.Equal(4, (int)full["matching_review_count"]!);
        Assert.Equal(1, (int)full["implementation_count"]!);
    }

    [Fact]
    public void DistinguishesFlaskCookieDecodingAuthenticationAndEmission()
    {
        using var source = new TestRepository();
        source.Write("sessions.py", """
            from base64 import urlsafe_b64decode
            from cryptography.fernet import Fernet as AuthenticatedCipher
            from flask import Request, request as incoming, Response
            from json import loads as from_json

            verifier = AuthenticatedCipher(load_key())

            def unsigned(request: Request):
                cookie = request.cookies["app_session"]
                return from_json(urlsafe_b64decode(cookie))

            def verified():
                cookie = incoming.cookies.get("app_session")
                return verifier.decrypt(cookie, ttl=3600)

            def emit(response: Response, value):
                response.set_cookie("app_session", value)
                response.set_cookie("app_session", value, None, None, "/", None, True, True, "Lax")
                response.set_cookie("app_session", "", max_age=0)

            def unrelated(request, response):
                response.set_cookie("app_session", "value")
                return verifier.decrypt(request.cookies["app_session"], ttl=3600)
            """);
        var report = source.Evidence().Evidence.OfType<PythonEvidence>().ToArray();
        var unsigned = Assert.Single(report, row => row.RuleId == "python-flask-unsigned-client-session");
        Assert.Equal("resource", unsigned.Kind);
        Assert.Contains("identity-consumer-not-established", unsigned.Tags);
        var verified = Assert.Single(report, row => row.RuleId == "python-flask-authenticated-session-control");
        Assert.Contains("expiry-enforced", verified.Tags);
        Assert.Single(report, row => row.RuleId == "python-flask-session-cookie-flags-review");
        Assert.Single(report, row => row.RuleId == "python-flask-session-cookie-control");
    }

    [Fact]
    public void RetainsExplicitIdentityAndRuntimePolicyWithRedactedSigningMaterial()
    {
        using var source = new TestRepository();
        using var artifacts = new TestRepository();
        const string sampleKey = "SourceFixtureSigningMaterial";
        source.Write("issuer.py", $$"""
            import jwt as tokens
            from flask import Flask

            app = Flask(__name__)
            app.config["SESSION_COOKIE_SECURE"] = False

            def issue(subject, expiry):
                signing = "{{sampleKey}}"
                return (
                    tokens.encode({"sub": subject}, signing),
                    tokens.encode({"sub": subject, "exp": expiry}, signing)
                )

            def inspect(token, key, other):
                options = {"verify_signature": False}
                tokens.decode(token, key, algorithms=["HS256"], options=options)
                tokens.decode(token, key, algorithms=["HS256"])
                other.decode(token, options={"verify_signature": False})

            def configured(token, key):
                flags = {"verify_signature": True}
                alias = flags
                alias["verify_signature"] = False
                tokens.decode(token, key, algorithms=["HS256"], options=flags)
            """);
        source.Write("project/settings.py", """
            INSTALLED_APPS = ["django.contrib.auth"]
            DEBUG = True
            MIDDLEWARE = []
            SESSION_COOKIE_HTTPONLY = True
            REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"]}
            """);
        source.Write("tool/settings.py", "DEBUG = True\n");
        var scan = source.Scan();
        Assert.DoesNotContain(sampleKey, scan.ToJsonString(), StringComparison.Ordinal);
        var evidence = scan["evidence"]!.AsArray();
        Assert.Equal(2, evidence.Count(e => (string?)e!["rule_id"] == PythonDocument.HardcodedSigningKey));
        Assert.Single(evidence, e => (string?)e!["rule_id"] == "python-jwt-unverified-decode");
        Assert.Single(evidence, e => (string?)e!["rule_id"] == "python-jwt-signature-validation-control");
        Assert.Single(evidence, e => (string?)e!["rule_id"] == "python-jwt-token-without-expiry-review");
        Assert.Single(evidence, e => (string?)e!["rule_id"] == "python-django-debug-enabled");
        Assert.Single(evidence, e => (string?)e!["rule_id"] == "python-django-csrf-middleware-not-observed-review");
        Assert.Single(evidence, e => (string?)e!["rule_id"] == "python-flask-session-cookie-flags-review");

        string inventory = Path.Combine(artifacts.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var value = ReviewBundles.InventoryList(inventory, new(Selection: "value"));
        Assert.Equal(2, (int)value["matching_count"]!);
        Assert.DoesNotContain(sampleKey, source.Reviews().ToJsonString(), StringComparison.Ordinal);
    }
}
