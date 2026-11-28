namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string CryptoEngine = "mehscan java-jca-randomness-policy 1";
    private static readonly (string Type, string Rule, string Capability)[] AlgorithmApis =
    [
        ("java.security.MessageDigest", "message-digest-selection", "cryptographic_hash"),
        ("javax.crypto.Cipher", "cipher-transformation", "cryptographic_encryption"),
        ("javax.crypto.Mac", "mac-algorithm-selection", "cryptographic_hash"),
        ("java.security.Signature", "signature-algorithm-selection", "cryptographic_hash"),
        ("javax.crypto.KeyGenerator", "key-generator-selection", "cryptographic_encryption"),
        ("javax.crypto.SecretKeyFactory", "password-kdf-algorithm-selection", "cryptographic_hash")
    ];

    private void CollectCrypto()
    {
        foreach (int n in operations)
        {
            if (!Valid(n)) continue;
            if (Kind(n) == "object_creation_expression") { CryptoMaterial(n); continue; }
            if (Operation(n) == "getInstance" && Args(n) is [int algorithm, ..])
            {
                foreach (var (type, rule, capability) in AlgorithmApis)
                {
                    if (!StaticCall(n, type)) continue;
                    string classification = AlgorithmClass(type, (Literal(algorithm).Value as StringLiteral)?.Value);
                    Crypto(n, rule, capability, new() { ["algorithm"] = algorithm },
                        classification is "weak-algorithm" or "weak-primitive-or-mode" or "authentication-not-established" ? ["CWE-327"] : [],
                        ["cryptography", "java-jca", classification, type.EndsWith(".Cipher", StringComparison.Ordinal) ? "transformation-literal" : "algorithm-literal"], Symbol(n, type));
                    break;
                }
            }
            else if (Operation(n) == "random" && StaticCall(n, "java.lang.Math") && Args(n).Length == 0 && SecurityPurpose(n))
                Crypto(n, "insecure-security-randomness", "random_generation", [], ["CWE-338"],
                    ["cryptography", "security-randomness", "math-random", "application-fix"]);
            else if (Operation(n) is "nextInt" or "nextLong" or "nextBytes" or "nextDouble" && SecurityPurpose(n))
            {
                int receiver = Receiver(n);
                if (Instance(receiver, "java.security.SecureRandom"))
                    Crypto(n, "secure-security-randomness-control", "random_generation", [], [], ["cryptography", "security-randomness", "secure-random", "control"]);
                else if (Instance(receiver, "java.util.Random") || Instance(receiver, "java.util.concurrent.ThreadLocalRandom"))
                    Crypto(n, "insecure-security-randomness", "random_generation", [], ["CWE-338"], ["cryptography", "security-randomness", "java-util-random", "application-fix"]);
            }
        }
    }

    private void CryptoMaterial(int n)
    {
        string type = FieldText(n, "type");
        if (TypeMatches(type, "javax.crypto.spec.PBEKeySpec") && Args(n) is [int password, int salt, int iterations, ..])
            Crypto(n, "password-kdf-parameters", "cryptographic_hash", new() { ["password"] = password, ["salt"] = salt, ["iterations"] = iterations }, [],
                ["cryptography", "password-kdf", "explicit-work-factor"]);
        else if (TypeMatches(type, "javax.crypto.spec.SecretKeySpec") && Args(n) is [int key, .., int algorithm] && FixedMaterial(key))
            Crypto(n, "hardcoded-secret-key-material", "credential_material", new() { ["algorithm"] = algorithm, ["key"] = key }, ["CWE-321"],
                ["cryptography", "hard-coded-key", "application-fix"]);
        else if (TypeMatches(type, "javax.crypto.spec.IvParameterSpec") && Args(n) is [int iv, ..] && FixedMaterial(iv))
            Crypto(n, "fixed-iv-or-nonce-material", "cryptographic_encryption", new() { ["value"] = iv }, ["CWE-329"], ["cryptography", "fixed-iv-or-nonce", "application-fix"]);
        else if (TypeMatches(type, "javax.crypto.spec.GCMParameterSpec") && Args(n) is [_, int nonce, ..] && FixedMaterial(nonce))
            Crypto(n, "fixed-iv-or-nonce-material", "cryptographic_encryption", new() { ["value"] = nonce }, ["CWE-329"], ["cryptography", "fixed-iv-or-nonce", "application-fix"]);
    }

    private bool FixedMaterial(int n, int depth = 0)
    {
        if (depth >= 5) return false;
        if (Literal(n).Value is StringLiteral) return true;
        if (Lookup(n) is {} binding && Stable(binding, n)) return FixedMaterial(binding.Value, depth + 1);
        if (Kind(n) == "array_initializer") return Named(n).All(c => Literal(c).Value is NumberLiteral);
        if (Kind(n) == "array_creation_expression")
        {
            int init = Field(n, "value");
            return init >= 0 ? FixedMaterial(init, depth + 1) : Named(n).Any(c => Kind(c) == "dimensions_expr" && Named(c).Any(i => Literal(i).Value is NumberLiteral));
        }
        return Operation(n) == "getBytes" && Literal(Receiver(n)).Value is StringLiteral;
    }

    private bool SecurityPurpose(int n)
    {
        static bool SecurityName(string name) => new[] { "token", "nonce", "password", "secret", "session", "salt", "otp", "key", "challenge" }
            .Any(term => name.Contains(term, StringComparison.OrdinalIgnoreCase));
        int method = Method(n);
        if (SecurityName(FieldText(method, "name"))) return true;
        int variable = Ancestor(n, kind => kind == "variable_declarator");
        return variable >= 0 && Method(variable) == method && SecurityName(FieldText(variable, "name"));
    }

    private void Crypto(int n, string rule, string capability, Dictionary<string, int> captures, string[] cwes, string[] tags, ResolvedSymbol? symbol = null) =>
        Add(n, "java-" + rule, "security_configuration", capability, captures, cwes, tags, "high", CryptoEngine, symbol);

    private static string AlgorithmClass(string type, string? value)
    {
        if (value == null) return "algorithm-runtime-review";
        string algorithm = value.ToUpperInvariant().Replace("-", "", StringComparison.Ordinal);
        bool weakPrimitive = algorithm is "DES" or "DESEDE" or "RC2" or "RC4";
        if (type == "javax.crypto.Cipher")
        {
            if (algorithm.Contains("/ECB", StringComparison.Ordinal) || weakPrimitive) return "weak-primitive-or-mode";
            if (algorithm.Contains("/GCM/", StringComparison.Ordinal) || algorithm.Contains("/CCM/", StringComparison.Ordinal) ||
                algorithm.Contains("CHACHA20POLY1305", StringComparison.Ordinal)) return "authenticated-encryption";
            if (algorithm.Contains("/CBC/", StringComparison.Ordinal) || algorithm.Contains("/CTR/", StringComparison.Ordinal)) return "authentication-not-established";
            return algorithm.StartsWith("RSA", StringComparison.Ordinal) && !algorithm.Contains("OAEP", StringComparison.Ordinal) ? "rsa-padding-review" : "transformation-review";
        }
        return type == "javax.crypto.KeyGenerator" && weakPrimitive || algorithm.Contains("MD5", StringComparison.Ordinal) ||
            algorithm.Contains("SHA1", StringComparison.Ordinal) && !algorithm.StartsWith("PBKDF2", StringComparison.Ordinal) ? "weak-algorithm" : "modern-algorithm";
    }
}
