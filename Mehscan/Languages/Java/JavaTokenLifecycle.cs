namespace Mehscan;

internal sealed partial class JavaDocument
{
    private static readonly string[] LifetimeFields = ["expires", "expiry", "expiration", "createdat", "issuedat"];

    private void CollectTokenLifecycle()
    {
        foreach (int owner in Named(0).Where(n => Kind(n) is "class_declaration" or "record_declaration"))
        {
            var fields = Named(Field(owner, "body"))
                .Where(n => Kind(n) == "field_declaration")
                .SelectMany(n => Named(n).Where(c => Kind(c) == "variable_declarator").Select(c => FieldText(c, "name"))).ToArray();
            if (fields.Any(name => LifetimeFields.Any(marker => name.Contains(marker, StringComparison.OrdinalIgnoreCase)))) continue;
            if (FieldText(owner, "name") == "Otp" && fields.Contains("otp") && fields.Contains("status"))
                Identity(owner, "otp-record-without-expiry", "resource", "authentication", [], ["CWE-613"], ["otp", "persistence", "expiry-field-not-observed"]);
            if (fields.Any(name => name.Equals("emailToken", StringComparison.OrdinalIgnoreCase)))
                Identity(owner, "stateful-email-token-without-expiry", "resource", "authentication", [], ["CWE-613"],
                    ["email-token", "persistence", "expiry-field-not-observed"]);
        }

        var relevant = operations.Where(n => Operation(n) is "generateRandom" or "findByEmailToken" or "setCount" or "setStatus" or "getStatus" or "getOtp" or "getUserFromToken")
            .ToLookup(Method);
        foreach (int method in methods)
        {
            foreach (int call in relevant[method])
            {
                if (!Valid(call)) continue;
                string operation = Operation(call);
                int receiver = Receiver(call);
                if (operation == "generateRandom" && Args(call) is [int length] && Literal(length).Value is NumberLiteral count)
                {
                    string type = Text(receiver);
                    if (type is "OTPGenerator" or "EmailTokenGenerator" && imports.FirstOrDefault(name => ShortName(name) == type) is {} canonical && StaticCall(call, canonical))
                    {
                        bool otp = type == "OTPGenerator";
                        if (count.Value != (otp ? "4" : "10")) continue;
                        Identity(call, otp ? "short-numeric-otp-generation" : "short-email-token-generation", "security_configuration",
                            otp ? "authentication" : "token_generation", new() { ["length"] = length }, [otp ? "CWE-307" : "CWE-330"],
                            otp ? ["otp", "four-digit", "requires-attempt-limit"] : ["email-token", "ten-character", "entropy-review"]);
                    }
                }
                else if (operation == "setCount" && OtpReceiver(receiver) && Args(call) is [int increment] &&
                    Kind(increment) == "binary_expression" && FieldText(increment, "operator") == "+" &&
                    Operation(Field(increment, "left")) == "getCount" &&
                    SameValue(Receiver(Field(increment, "left")), receiver) && Literal(Field(increment, "right")).Value is NumberLiteral { Value: "1" })
                    OtpAttemptLimit(method, call, receiver);
                else if (operation == "setStatus" && FieldText(method, "name").StartsWith("validate", StringComparison.OrdinalIgnoreCase) &&
                    OtpReceiver(receiver) && Args(call) is [int status] && Text(status) == "INACTIVE")
                    Identity(method, "otp-single-use-invalidation-control", "validation", "authentication", [], ["CWE-613"],
                        ["otp", "single-use", "inactive-after-success"]);
                else if (operation == "getStatus" && FieldText(method, "name").StartsWith("validate", StringComparison.OrdinalIgnoreCase) &&
                    OtpReceiver(receiver) && ChainAfter(call).Any(parent => Operation(parent) == "equals" && Args(parent) is [int state] && Text(state) == "ACTIVE") &&
                    relevant[method].Any(other => Operation(other) == "getOtp" && SameValue(Receiver(other), receiver)))
                    Identity(method, "otp-active-status-validation-control", "validation", "authentication", [], ["CWE-613"],
                        ["otp", "active-status", "value-and-subject-match"]);
                else if (operation == "findByEmailToken" && Lookup(receiver) is {} binding && project.Find(TypeReference(Text(binding.Type))) is { Interface: true } &&
                    !operations.Any(other => Contains(method, other) && Operation(other) is "getStatus" or "setStatus" or "setEmailToken" or "delete"))
                    Identity(call, "email-token-use-without-lifecycle-control", "sensitive_operation", "authentication", [], ["CWE-613"],
                        ["email-token", "status-check-not-observed", "single-use-not-observed"]);
            }
        }
    }

    private bool OtpReceiver(int n) => Lookup(n) is {} binding && Text(binding.Type) == "Otp" &&
        project.Find(TypeReference(Text(binding.Type))) is not null;

    private void OtpAttemptLimit(int method, int counter, int receiver)
    {
        bool guarded = NearbyCall(counter, "getCount", n =>
        {
            if (!SameValue(Receiver(n), receiver)) return false;
            int comparison = tree[n].Parent;
            int branch = Ancestor(n, k => k == "if_statement");
            if (Kind(comparison) != "binary_expression" || branch < 0 || !Contains(Field(branch, "condition"), n) ||
                FieldText(comparison, "operator") is not ("==" or ">" or ">=") || Literal(Field(comparison, "right")).Value is not NumberLiteral) return false;
            int consequence = Field(branch, "consequence");
            return Exits(consequence) || operations.Any(call => Contains(consequence, call) && Operation(call) == "invalidateOtp" &&
                Args(call) is [int value] && SameValue(receiver, value));
        });
        Identity(method, guarded ? "otp-attempt-limit-control" : "otp-counter-without-enforced-limit", guarded ? "validation" : "security_configuration",
            "authentication", [], ["CWE-307"], guarded ? ["otp", "attempt-limit", "invalidation-observed"] : ["otp", "attempt-counter", "limit-not-observed"]);
    }
}
