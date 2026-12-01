using Mehscan.Testing;

namespace Mehscan.Python.Tests;

public sealed class PythonCredentialTests
{
    [Fact]
    public void TracesCredentialValuesIntoBoundLogArguments()
    {
        using var source = new TestRepository();
        source.Write("app.py", """
            import logging
            from flask import request

            log = logging.getLogger(__name__)

            def inspect(other):
                token = request.headers.get("Authorization")[7:]
                payload = {"token": token}
                log.debug(f"request identity {payload}")
                body = request.get_json()
                key = body.get("service_api_key")
                log.warning("configuration %s", key)
                log.warning("truncated %.4s", key)
                log.warning("length %s", len(token))
                other.warning("unbound %s", key)
            """);
        var findings = source.Evidence().Evidence.OfType<PythonEvidence>()
            .Where(row => row.RuleId == "python-request-credential-logging").ToArray();
        Assert.Equal(2, findings.Length);
        Assert.All(findings, row => Assert.Equal(["CWE-532"], row.CweCandidates!));
        Assert.Contains(findings, row => row.Captures!["credential_origin"].Text.Contains("Authorization", StringComparison.Ordinal));
        Assert.Contains(findings, row => row.Captures!["credential_origin"].Text.Contains("service_api_key", StringComparison.Ordinal));
    }
}
