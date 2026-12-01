namespace Mehscan;

internal sealed partial class PythonDocument
{
    private const string CookieSecure = "python-cookie-secure-flag";
    private const string CookieHttpOnly = "python-cookie-httponly-flag";
    private const string TlsVerification = "python-tls-verification";
    internal static bool SupportsPolicyFlags(string id) => id is CookieSecure or CookieHttpOnly or TlsVerification;

    private void AddPolicyFlags(IReadOnlyDictionary<string, RuleDefinition> definitions, List<PythonEvidence> output)
    {
        if (source.Bytes.AsSpan().IndexOf("set_cookie"u8) >= 0)
        {
            foreach (int call in calls)
            {
                int function = Field(call, "function");
                if (Kind(function) != "attribute" || Name(function, "attribute") != "set_cookie" || MemberWritten(function) || !Valid(call)) continue;
                string? response = ResponseBinding(Field(function, "object"));
                if (response == null) continue;
                var args = Args(call);
                int cookie = args.Operand(0, "key");
                if (cookie < 0) continue;
                if (response.StartsWith("flask.", StringComparison.Ordinal) && SessionCookieName(cookie))
                {
                    AddFlaskCookiePolicy(call, cookie, args, output);
                    continue;
                }
                Flag(CookieSecure, args.Keyword("secure"), "secure");
                Flag(CookieHttpOnly, args.Keyword("httponly"), "http_only");

                void Flag(string id, int flag, string role)
                {
                    if (flag < 0) return;
                    var definition = definitions[id];
                    string[] tags = Kind(StableValue(flag)) == "false" ? definition.Tags : [.. definition.Tags, RuntimePolicyResearch];
                    output.Add(Observe(definition, call, Locate(call), new() { [role] = flag, ["cookie"] = cookie }, tags, null, null));
                }
            }
        }

        if (source.Bytes.AsSpan().IndexOf("check_hostname"u8) < 0 && source.Bytes.AsSpan().IndexOf("verify"u8) < 0) return;
        for (int assignment = 1; assignment < tree.Count; assignment++)
        {
            if (Kind(assignment) != "assignment") continue;
            int member = Field(assignment, "left");
            if (Kind(member) != "attribute") continue;
            string name = Name(member, "attribute");
            if (name is not ("verify" or "check_hostname" or "verify_mode") || !Valid(assignment)) continue;
            int owner = StableValue(Field(member, "object"));
            if (Kind(owner) != "call") continue;
            string? constructor = Resolve(Field(owner, "function"), bindingModules)?.Canonical;
            bool requests = name == "verify" && constructor is "requests.Session" or "requests.sessions.Session" or "requests.session";
            bool ssl = name is "check_hostname" or "verify_mode" && constructor is "ssl.SSLContext" or "ssl.create_default_context";
            if (!requests && !ssl) continue;
            int value = Field(assignment, "right");
            if (value < 0) continue;
            int literal = StableValue(value);
            string? mode = name == "verify_mode" ? Resolve(literal, bindingModules)?.Canonical : null;
            if (name == "verify_mode" ? mode == "ssl.CERT_REQUIRED" : Kind(literal) == "true") continue;
            bool disabled = name == "verify_mode" ? mode == "ssl.CERT_NONE" : Kind(literal) == "false";
            var rule = definitions[TlsVerification];
            string[] tags = disabled ? rule.Tags : [.. rule.Tags, RuntimePolicyResearch];
            output.Add(Observe(rule, assignment, Locate(assignment), new() { ["verification"] = value, ["operation"] = member }, tags, null, null));
        }
    }

    private string? ResponseBinding(int node)
    {
        node = StableValue(node);
        int binding = Kind(node) == "call" ? Field(node, "function") :
            Kind(node) == "identifier" && parameterTypes.TryGetValue((scopes[node], Text(node)), out int annotation) ? annotation : -1;
        string? canonical = Resolve(binding, bindingModules)?.Canonical;
        return canonical is
            "flask.Response" or "flask.wrappers.Response" or "flask.make_response" or "flask.helpers.make_response" or "flask.jsonify" or "flask.json.jsonify" or
            "django.http.HttpResponse" or "django.http.JsonResponse" or "django.http.HttpResponseRedirect" or "django.http.response.HttpResponse" or
            "django.http.response.JsonResponse" or "django.http.response.HttpResponseRedirect" or
            "fastapi.Response" or "fastapi.responses.Response" or "fastapi.responses.JSONResponse" or "fastapi.responses.HTMLResponse" or "fastapi.responses.RedirectResponse" or
            "starlette.responses.Response" or "starlette.responses.JSONResponse" or "starlette.responses.HTMLResponse" or "starlette.responses.RedirectResponse"
            ? canonical : null;
    }
}
