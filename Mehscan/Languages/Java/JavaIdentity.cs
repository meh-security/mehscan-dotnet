namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string IdentityEngine = "mehscan java-identity-policy 1";
    private const string Nimbus = "com.nimbusds.jwt.";
    private const string JwsHeader = "com.nimbusds.jose.JWSHeader";
    private const string Jwts = "io.jsonwebtoken.Jwts";

    private void CollectIdentity()
    {
        foreach (int n in operations)
        {
            if (Kind(n) != "method_invocation" || !Valid(n)) continue;
            int receiver = Receiver(n);
            switch (Operation(n))
            {
                case "parse" when Args(n) is [int token, ..]:
                    if (StaticCall(n, Nimbus + "JWTParser") && ReachesClaims(n) && !NearbyCall(n, "verify", call => Instance(Receiver(call), Nimbus + "SignedJWT")))
                        Identity(n, "nimbus-claims-without-verification", "sensitive_operation", "authentication", new() { ["token"] = token }, ["CWE-347"],
                            ["jwt", "nimbus", "claims-before-verification", "signature-not-observed-in-method"]);
                    else if (StaticCall(n, Nimbus + "PlainJWT") && ReturnsTrue(Method(n)))
                        Identity(n, "nimbus-plain-jwt-accepted", "sensitive_operation", "authentication", new() { ["token"] = token }, ["CWE-347"],
                            ["jwt", "nimbus", "plain-jwt", "accepted-as-valid"]);
                    break;
                case "verify" when Instance(receiver, Nimbus + "SignedJWT"):
                    Identity(n, "nimbus-signature-verification-control", "validation", "authentication", [], ["CWE-347"], ["jwt", "nimbus", "signature-verification"]);
                    break;
                case "getAlgorithm" when Instance(receiver, JwsHeader) &&
                    NearbyCall(n, "", call => TypeMatches(FieldText(call, "type"), "com.nimbusds.jose.crypto.MACVerifier", call)) &&
                    NearbyCall(n, "", call => TypeMatches(FieldText(call, "type"), "com.nimbusds.jose.crypto.RSASSAVerifier", call)):
                    Identity(n, "jwt-header-selects-verifier-family", "sensitive_operation", "authentication", [], ["CWE-347"], ["jwt", "algorithm-confusion", "header-selected-verifier-family"]);
                    break;
                case "getJWKURL" when Instance(receiver, JwsHeader) && ChainAfter(n).Any(call => Operation(call) == "openConnection"):
                    Identity(n, "jwt-header-jku-key-trust", "sensitive_operation", "authentication", [], ["CWE-347", "CWE-918"], ["jwt", "jku", "header-selected-key-url", "remote-key-trust"]);
                    break;
                case "getKeyID" when Instance(receiver, JwsHeader):
                    Identity(n, "jwt-key-identifier-trust-review", "sensitive_operation", "authentication", [], ["CWE-347"], ["jwt", "kid", "key-selection-review"]);
                    break;
                case "compact":
                    JwtBuilder(n, receiver);
                    break;
                case "encode" when InstanceAny(receiver, PasswordEncoders):
                    Identity(n, "spring-password-encoding-control", "validation", "authentication", [], ["CWE-916"], ["password", "spring-security", "password-encoder"]);
                    break;
            }
        }
    }

    private static readonly string[] PasswordEncoders = ["org.springframework.security.crypto.password.PasswordEncoder",
        "org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder", "org.springframework.security.crypto.argon2.Argon2PasswordEncoder",
        "org.springframework.security.crypto.scrypt.SCryptPasswordEncoder", "org.springframework.security.crypto.password.Pbkdf2PasswordEncoder"];

    private bool NearbyCall(int anchor, string name, Func<int, bool> accepts)
    {
        int owner = Method(anchor);
        return owner >= 0 && operations.Any(n => Contains(owner, n) && Operation(n) == name && accepts(n));
    }
    private bool ReturnsTrue(int method)
    {
        int body = Field(method, "body");
        int final = Named(body).LastOrDefault(-1);
        return Kind(final) == "return_statement" && Literal(Named(final).FirstOrDefault(-1)).Value is BooleanLiteral { Value: true };
    }
    private IEnumerable<int> ChainAfter(int n)
    {
        for (int current = tree[n].Parent; Kind(current) == "method_invocation" && Contains(Receiver(current), n); current = tree[current].Parent)
            yield return current;
    }
    private bool ReachesClaims(int parsed)
    {
        if (ChainAfter(parsed).Any(call => Operation(call) == "getJWTClaimsSet")) return true;
        int variable = tree[parsed].Parent;
        int name = Kind(variable) == "variable_declarator" ? Field(variable, "name") : -1;
        return name >= 0 && NearbyCall(parsed, "getJWTClaimsSet", call => Lookup(Receiver(call)) is {} b && b.Name == name && Stable(b, call));
    }

    private void JwtBuilder(int n, int receiver)
    {
        bool signing = false, expiry = false;
        for (int depth = 0; depth < 12 && Kind(receiver) == "method_invocation"; depth++, receiver = Receiver(receiver))
        {
            string method = Operation(receiver);
            signing |= method == "signWith";
            expiry |= method is "expiration" or "setExpiration";
            if (method != "builder" || !StaticCall(receiver, Jwts)) continue;
            if (!signing) return;
            Identity(n, expiry ? "jwt-expiring-signed-token-control" : "jwt-signed-token-without-expiration",
                expiry ? "validation" : "security_configuration", "authentication", [], ["CWE-613"],
                ["jwt", "jjwt", "signed-token", expiry ? "expiration" : "expiration-not-observed"]);
            return;
        }
    }

    private void Identity(int n, string rule, string kind, string capability, Dictionary<string, int> operands, string[] cwes, string[] tags) =>
        Add(n, "java-" + rule, kind, capability, operands, cwes, tags, "high", IdentityEngine);
}
