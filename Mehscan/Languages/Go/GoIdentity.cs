namespace Mehscan;

internal sealed partial class GoDocument
{
    private IEnumerable<CallSummary> SummarizeIdentity()
    {
        foreach (var (name, function, _) in Callables())
        {
            int[] parameters = Children(Field(function, "parameters"))
                .SelectMany(p => Children(p).Where(n => tree.FieldName(n) == "name")).ToArray();
            if (parameters.Length == 0) continue;
            foreach (int n in Subtree(Field(function, "body")))
            {
                if (Kind(n) == "return_statement" && Children(Children(n).FirstOrDefault(-1)).ToArray() is [var result] &&
                    Kind(result) == "selector_expression" && Name(result, "field") == "Value" &&
                    Site(OriginValue(Field(result, "operand"))) is { Method: "Cookie" } cookie && Type(cookie.Receiver) == "net/http.Request")
                {
                    foreach (int index in ParameterInputs(cookie.Arg(0), parameters, 0).Distinct())
                        yield return new(this, function, index, "go-cookie-helper-source");
                }
                if (Kind(n) != "call_expression") continue;
                var call = Site(n);
                if (!Md5Input(call)) continue;
                foreach (int index in ParameterInputs(call.Arg(0), parameters, 0).Distinct())
                    yield return new(this, function, index, "go-md5-password-hash");
            }
        }
    }

    private bool Md5Input(Call call) => call.Canonical == "crypto/md5.Sum" || call.Method == "Write" && Type(call.Receiver) == "crypto/md5.Hash";

    private void CollectIdentity(Call call)
    {
        if (Md5Input(call)) CollectPasswordDigest(call.Node, call.Arg(0), -1);
        if (call.Canonical != "encoding/json.Unmarshal" || call.Arg(1) < 0) return;
        int value = Unwrap(call.Arg(1));
        if (Kind(value) != "unary_expression" || Name(value, "operator") != "&") return;
        int target = Field(value, "operand");
        string? type = Type(target);
        int input = OriginValue(call.Arg(0));
        if (!Family(type, GoApi.Mongo) || type?.EndsWith(".M", StringComparison.Ordinal) != true ||
            !observations.ContainsKey(("go-net-http-request-body", input))) return;
        Synthetic(call.Node, "go-request-object-mongodb-filter", "sensitive_operation", "database_query", Cwes("CWE-943"),
            ["database", "mongodb", "request-object", "review-origin:decision-critical"],
            Operands(("nosql_query", call.Arg(0)), ("target", target), ("dynamic_operand", call.Arg(0))));
    }

    private void CollectPasswordDigest(int node, int operand, int helper)
    {
        int password = PasswordInput(operand, 0);
        if (password < 0) return;
        Synthetic(password, "go-password-credential-source", "source", "credential_material", Cwes("CWE-916"),
            ["password", "credential", "http-request"], Operands(("credential", password)), VulnerabilityEngine, "high");
        Synthetic(node, "go-md5-password-hash", "sink", "cryptographic_hash", Cwes("CWE-916"),
            ["md5", "password", "review-origin:decision-critical"], Operands(("password", operand), ("helper_definition", helper)), VulnerabilityEngine, "high");
    }

    private int PasswordInput(int n, int depth)
    {
        n = Unwrap(n);
        if (n < 0 || depth > FlowDepth) return -1;
        if (Kind(n) == "identifier") return PasswordInput(Initializer(n), depth + 1);
        if (Kind(n) == "type_conversion_expression") return PasswordInput(Field(n, "operand"), depth + 1);
        var call = Site(n);
        if (Type(call.Receiver) == "net/http.Request" && call.Method is "FormValue" or "PostFormValue" &&
            String(call.Arg(0))?.ToLowerInvariant() is "password" or "passwd" or "passphrase") return n;
        return -1;
    }
}
