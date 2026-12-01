namespace Mehscan;

internal sealed partial class PythonDocument
{
    private static readonly RuleDefinition DecodedFlaskSession = Policy("python-flask-unsigned-client-session", "authentication", "CWE-345") with
    {
        Kind = "resource", Cwe = ["CWE-345", "CWE-565"]
    };
    private static readonly RuleDefinition VerifiedFlaskSession = Policy("python-flask-authenticated-session-control", "authentication");

    private void AddFlaskSessionReads(Dictionary<int, PythonEvidence> ingress, List<PythonEvidence> evidence)
    {
        if (ingress.Count == 0 || source.Bytes.AsSpan().IndexOf("cookies"u8) < 0) return;
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            if (MemberWritten(function) || !Valid(call)) continue;
            var args = Args(call);
            if (args.OpaqueKeywords || !args.FixedPositionalCount) continue;
            if (Resolve(function, bindingModules)?.Canonical == "json.loads")
            {
                int decoder = StableValue(args.Operand(0, "s"));
                if (Kind(decoder) != "call" || Resolve(Field(decoder, "function"), bindingModules)?.Canonical is not
                    ("base64.b64decode" or "base64.urlsafe_b64decode")) continue;
                int cookie = StableValue(Args(decoder).Operand(0, "s"));
                if (!FlaskSessionCookie(cookie, ingress)) continue;
                var rule = DecodedFlaskSession;
                evidence.Add(Observe(rule, call, Locate(call), new() { ["cookie"] = cookie, ["decoder"] = decoder },
                    [.. rule.Tags, "decode-step-does-not-authenticate", "identity-consumer-not-established"], null, null));
                continue;
            }
            if (Kind(function) != "attribute" || Name(function, "attribute") != "decrypt") continue;
            int instance = StableValue(Field(function, "object"));
            if (Kind(instance) != "call" || Resolve(Field(instance, "function"), bindingModules)?.Canonical != "cryptography.fernet.Fernet") continue;
            int input = StableValue(args.Operand(0, "token"));
            if (!FlaskSessionCookie(input, ingress)) continue;
            var verified = new Dictionary<string, int> { ["cookie"] = input };
            int ttl = args.Operand(1, "ttl");
            string ttlTag = "expiry-unresolved";
            if (ttl >= 0)
            {
                verified.Add("ttl", ttl);
                int constant = StableValue(ttl);
                if (Kind(constant) == "integer" && long.TryParse(Text(constant), out long seconds) && seconds > 0) ttlTag = "expiry-enforced";
            }
            evidence.Add(Observe(VerifiedFlaskSession, call, Locate(call), verified, ["flask", "authenticated-encryption", ttlTag], null, null));
        }
    }

    private bool FlaskSessionCookie(int input, Dictionary<int, PythonEvidence> ingress)
    {
        if (!ingress.ContainsKey(input)) return false;
        int collection = Kind(input) == "subscript" ? Field(input, "value") : Field(Field(input, "function"), "object");
        int key = Kind(input) == "subscript" ? Field(input, "subscript") : Args(input).Operand(0, null);
        return Name(collection, "attribute") == "cookies" &&
            RequestOwner(Field(collection, "object"), bindingModules) == "flask.request" && SessionCookieName(key);
    }

    private bool SessionCookieName(int key) => String(StableValue(key)) is {} name &&
        name.Split(['_', '-', '.'], StringSplitOptions.RemoveEmptyEntries).Any(part =>
            part.Equals("session", StringComparison.OrdinalIgnoreCase) || part.Equals("auth", StringComparison.OrdinalIgnoreCase));

    private void AddFlaskCookiePolicy(int call, int cookie, PythonArguments args, List<PythonEvidence> output)
    {
        if (!SessionCookieName(cookie) || args.OpaqueKeywords || !args.FixedPositionalCount || IsZero("max_age", 2) || IsZero("expires", 3)) return;
        int secure = args.Operand(6, "secure"), httpOnly = args.Operand(7, "httponly"), sameSite = args.Operand(8, "samesite");
        bool secured = Kind(StableValue(secure)) == "true", http = Kind(StableValue(httpOnly)) == "true";
        bool restricted = String(StableValue(sameSite))?.ToLowerInvariant() is "lax" or "strict";
        var rule = secured && http && restricted ? FlaskCookieControl : FlaskCookieDisabled;
        var operands = new Dictionary<string, int> { ["cookie"] = cookie };
        if (secure >= 0) operands.Add("secure", secure);
        if (httpOnly >= 0) operands.Add("http_only", httpOnly);
        if (sameSite >= 0) operands.Add("same_site", sameSite);
        List<string> cwes = [];
        if (!secured) cwes.Add("CWE-614");
        if (!http) cwes.Add("CWE-1004");
        if (!restricted) cwes.Add("CWE-1275");
        output.Add(Observe(rule with { Cwe = [.. cwes] }, call, Locate(call), operands, rule.Tags, null, null));

        bool IsZero(string name, int index) => StableValue(args.Operand(index, name)) is >= 0 and var flag && Kind(flag) == "integer" && Text(flag) == "0";
    }
}
