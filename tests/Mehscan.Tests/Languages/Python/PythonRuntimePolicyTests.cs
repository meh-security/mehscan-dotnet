using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonRuntimePolicyTests
{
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
