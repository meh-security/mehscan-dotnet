using System.Globalization;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string CryptoEngine = "mehscan csharp-crypto-policy 2", WeakConfig = "security_configuration";
    public static readonly string[] CryptoRuleIds = Array.ConvertAll(new[] {
        "identity-weak-password-policy", "identity-password-length-control", "identity-password-policy-review", "identity-weak-lockout-policy",
        "identity-lockout-control", "identity-lockout-policy-review", "identity-password-hasher-weak-parameters", "identity-password-hasher-parameter-control",
        "password-kdf-weak-parameters", "password-kdf-parameter-control", "argon2id-weak-parameters", "argon2id-parameter-control",
        "security-token-csprng-control", "security-token-weak-randomness", "security-token-guid-suitability-review",
        "aes-ecb-mode", "aes-random-iv-control", "aes-constant-iv", "aes-gcm-random-nonce-control", "aes-gcm-constant-nonce",
        "hardcoded-jwt-signing-key", "jwt-signing-with-hardcoded-key", "jwt-expiry-control", "jwt-missing-expiry-review"
    }, rule => "csharp-" + rule);

    public void CollectCryptoPolicy()
    {
        var text = tree.Source;
        if (text.IndexOf("Identity"u8) >= 0 || text.IndexOf("PasswordHasherOptions"u8) >= 0)
            foreach (int call in invocations)
            {
                string policy = Compact(Text(call));
                if (policy.Contains("Configure<IdentityOptions>(") || policy.Contains("AddIdentity<") || policy.Contains("AddDefaultIdentity<"))
                    AccountPolicy(call);
                if (!policy.Contains("Configure<PasswordHasherOptions>")) continue;
                ulong? iterations = AssignedNumber(call, "IterationCount");
                bool weak = policy.Contains("CompatibilityMode=PasswordHasherCompatibilityMode.IdentityV2") || iterations < 100000;
                if (weak) Crypto(call, WeakConfig, "cryptographic_hash", "identity-password-hasher-weak-parameters", "password", "CWE-916",
                    ["aspnet-identity", "password-hashing", "weak-parameters", "needs-verification", "iterations:" + Num(iterations)]);
                else if (iterations >= 100000 && (!policy.Contains("CompatibilityMode=") || policy.Contains("CompatibilityMode=PasswordHasherCompatibilityMode.IdentityV3")))
                    Crypto(call, "validation", "cryptographic_hash", "identity-password-hasher-parameter-control", "password", "CWE-916",
                        ["aspnet-identity", "password-hashing", "explicit-work-factor"]);
            }
        if (text.IndexOf("Pbkdf2"u8) >= 0 || text.IndexOf("HashPassword"u8) >= 0)
            foreach (int call in invocations)
            {
                string fn = Compact(Text(tree.Field(call, "function")));
                bool pbkdf = fn.EndsWith("KeyDerivation.Pbkdf2", StringComparison.Ordinal);
                if (!pbkdf && !fn.EndsWith("BCrypt.HashPassword", StringComparison.Ordinal)) continue;
                var args = Named(tree.Field(call, "arguments")).Take(4).ToArray();
                if (args.Length < 2) continue;
                ulong? factor = Number(pbkdf ? (args.Length > 3 ? args[3] : -1) : args[1]);
                bool weak = pbkdf ? factor < 600000 || CryptoConstant(args[1]) : factor < 10;
                if (!weak && (pbkdf ? !(factor >= 600000 && CryptoRandom(call, args[1])) : factor == null)) continue;
                Crypto(call, weak ? WeakConfig : "validation", "cryptographic_hash", weak ? "password-kdf-weak-parameters" : "password-kdf-parameter-control",
                    "password", "CWE-916", ["password-hashing", pbkdf ? "pbkdf2" : "bcrypt", weak ? "weak-parameters" : "parameter-control", "work-factor:" + Num(factor)]);
            }
        if (text.IndexOf("Argon2id"u8) >= 0)
            foreach (int n in creations.Where(n => Terminal(TypeName(Text(tree.Field(n, "type")))) == "Argon2id"))
            {
                if (AssignedNumber(n, "Iterations") is not {} rounds || AssignedNumber(n, "MemorySize") is not {} memory ||
                    AssignedNumber(n, "DegreeOfParallelism") is not {} threads) continue;
                bool ok = threads >= 1 && (memory >= 47104 && rounds >= 1 || memory >= 19456 && rounds >= 2 || memory >= 12288 && rounds >= 3 ||
                    memory >= 9216 && rounds >= 4 || memory >= 7168 && rounds >= 5);
                Crypto(n, ok ? "validation" : WeakConfig, "cryptographic_hash", ok ? "argon2id-parameter-control" : "argon2id-weak-parameters",
                    "password", "CWE-916", ["password-hashing", "argon2id", ok ? "parameter-control" : "weak-parameters", "memory-kib:" + Num(memory),
                        "iterations:" + Num(rounds), "parallelism:" + Num(threads)]);
            }
        if (text.IndexOf("Random"u8) >= 0 || text.IndexOf("Guid"u8) >= 0 || text.IndexOf("RNGCryptoServiceProvider"u8) >= 0) CollectGenerators();
        if (text.IndexOf("Encrypt"u8) >= 0 || text.IndexOf("IV"u8) >= 0 || text.IndexOf("ECB"u8) >= 0) CollectEncryption();
        if (text.IndexOf("SigningCredentials"u8) >= 0 || text.IndexOf("JwtSecurityToken"u8) >= 0 || text.IndexOf("SecurityTokenDescriptor"u8) >= 0) CollectSigning();
    }

    private void AccountPolicy(int call)
    {
        if (AssignedNumber(call, "Password.RequiredLength") is {} length)
        {
            bool weak = length < 8, controlled = length >= 15;
            Crypto(call, weak ? WeakConfig : controlled ? "validation" : "resource", "authentication", weak ? "identity-weak-password-policy" :
                controlled ? "identity-password-length-control" : "identity-password-policy-review", "password_policy", "CWE-521",
                PolicyTags(weak, controlled, "password-policy", ["required-length:" + Num(length), "require-digit:" + Flag("Password.RequireDigit"),
                    "require-lowercase:" + Flag("Password.RequireLowercase"), "require-uppercase:" + Flag("Password.RequireUppercase"),
                    "require-symbol:" + Flag("Password.RequireNonAlphanumeric"), "required-unique-chars:" + Num(AssignedNumber(call, "Password.RequiredUniqueChars"))]));
        }
        bool? allowed = AssignedFlag("Lockout.AllowedForNewUsers");
        ulong? attempts = AssignedNumber(call, "Lockout.MaxFailedAccessAttempts");
        if (allowed != null || attempts != null)
        {
            bool weak = allowed == false || attempts is 0 or > 10, controlled = allowed == true && attempts is >= 1 and <= 10;
            Crypto(call, weak ? WeakConfig : controlled ? "validation" : "resource", "authentication", weak ? "identity-weak-lockout-policy" :
                controlled ? "identity-lockout-control" : "identity-lockout-policy-review", "lockout_policy", "CWE-307",
                PolicyTags(weak, controlled, "account-lockout", ["allowed-for-new-users:" + FormatFlag(allowed), "max-failed-attempts:" + Num(attempts)]));
        }
        bool? AssignedFlag(string key) => AssignedValues(call, key).Select(n => (Literal(n).Value as BooleanLiteral)?.Value).FirstOrDefault(x => x != null);
        static string FormatFlag(bool? value) => value switch { true => "true", false => "false", _ => "unknown" };
        string Flag(string key) => FormatFlag(AssignedFlag(key));
        static string[] PolicyTags(bool weak, bool control, string policy, string[] settings) =>
            ["aspnet-identity", policy, weak ? "recommendation:fix-application" : control ? "recommendation:control-present" : "recommendation:review-policy",
                .. settings, "needs-verification", .. (weak || control ? Array.Empty<string>() : ["policy-occurrence:no-weak-decision"])];
    }

    private DotnetEvidence Crypto(int n, string kind, string capability, string rule, string role, string cwe, string[] tags) =>
        AddObservation(n, n, "csharp-" + rule, kind, capability, role, [cwe], tags, CryptoEngine, "medium", version: 2, includeLiteral: false);

    private static string Num(ulong? value) => value?.ToString(CultureInfo.InvariantCulture) ?? "unknown";
    private ulong? Number(int node)
    {
        if (node < 0) return null;
        string raw = (Literal(node).Value as NumberLiteral)?.Value ?? Text(node).Trim().Replace("_", "");
        return ulong.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out ulong result) ? result : null;
    }
    private ulong? AssignedNumber(int site, string name) => AssignedValues(site, name).Select(Number).FirstOrDefault(x => x != null);
    private IEnumerable<int> AssignedValues(int site, string name)
    {
        for (int n = site + 1; n < tree[site].Next; n++)
            if (Kind(n) == "assignment_expression" && Compact(Text(tree.Field(n, "left"))).EndsWith(name, StringComparison.Ordinal))
                yield return tree.Field(n, "right");
    }

    private IEnumerable<int> CryptoLocals(int site, string name)
    {
        int method = FindAncestor(site, "method_declaration");
        if (method < 0 || !Identifier(name)) yield break;
        foreach (int n in ReceiverDeclarations(name))
            if (n > method && n < site && Kind(n) == "variable_declarator" && DatabaseLocalVisible(n, site)) yield return n;
    }
    private int CryptoInitializer(int site, int value) => CryptoLocals(site, Compact(Text(value))).Select(Initializer).LastOrDefault(n => n >= 0, -1);
    private bool CryptoConstant(int node)
    {
        if (Literal(node).Value is StringLiteral) return true;
        for (int n = node; n < tree[node].Next; n++) if (Kind(n) == "string_literal") return true;
        return false;
    }
    private bool CryptoRandom(int site, int value)
    {
        string name = Compact(Text(value));
        if (name.Contains("RandomNumberGenerator.GetBytes(")) return true;
        if (!Identifier(name)) return false;
        if (Compact(Text(CryptoInitializer(site, value))).Contains("RandomNumberGenerator.GetBytes(")) return true;
        int method = FindAncestor(site, "method_declaration");
        return method >= 0 && invocations.Any(n => n > method && n < site && Compact(Text(n)).Contains("RandomNumberGenerator.Fill(" + name + ")"));
    }
}
