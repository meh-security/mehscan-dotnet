namespace Mehscan;

internal sealed partial class PythonDocument
{
    private static readonly RuleDefinition LoggedCredential = new("python-request-credential-logging", "sensitive_operation", "logging",
        "high", 1, ["CWE-532"], ["logging", "credential", "request-derived", "plaintext-value"], []);

    private void AddCredentialLogging(Dictionary<int, PythonEvidence> ingress, List<PythonEvidence> evidence)
    {
        if (ingress.Count == 0 || !names.Values.Any(import => import != null && Head(import.Canonical) == "logging")) return;
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            var logging = LoggingDeclaration(function);
            if (logging < 0 || !Valid(call)) continue;
            var args = Args(call);
            int message = args.Operand(logging, "msg");
            if (message < 0) continue;
            int budget = 96;
            int credential = CredentialOrigin(message, ingress, 8, ref budget);
            if (credential < 0 && String(StableValue(message)) is {} format && args.FixedPositionalCount && !args.OpaqueKeywords)
                credential = LoggingFormatOrigin(format, args, logging + 1, ingress, ref budget);
            if (credential < 0) continue;
            var operands = new Dictionary<string, int> { ["message"] = message, ["credential_origin"] = credential };
            OperandFact[] facts = [new("credential_source", "semantic_definition", Locate(credential), "credential field from the bound request",
                ["effective_log_level", "retention_and_access"])];
            evidence.Add(Observe(LoggedCredential, call, Locate(call), operands, LoggedCredential.Tags, facts, null));
        }
    }

    private int LoggingDeclaration(int function)
    {
        string method = Kind(function) == "attribute" ? Name(function, "attribute") : Text(function);
        string? canonical = Resolve(function, bindingModules)?.Canonical;
        if (canonical?.StartsWith("logging.", StringComparison.Ordinal) == true) method = canonical["logging.".Length..];
        else
        {
            if (Kind(function) != "attribute" || MemberWritten(function)) return -1;
            int owner = StableValue(Field(function, "object"));
            if (Kind(owner) != "call" || Resolve(Field(owner, "function"), bindingModules)?.Canonical is not
                ("logging.getLogger" or "logging.Logger" or "logging.LoggerAdapter")) return -1;
        }
        return method is "debug" or "info" or "warning" or "warn" or "error" or "critical" or "exception" or "fatal" ? 0 :
            method == "log" ? 1 : -1;
    }

    private int LoggingFormatOrigin(ReadOnlySpan<char> format, PythonArguments args, int position, Dictionary<int, PythonEvidence> ingress, ref int budget)
    {
        int first = -1;
        while (!format.IsEmpty)
        {
            int percent = format.IndexOf('%');
            if (percent < 0) break;
            format = format[(percent + 1)..];
            if (format.IsEmpty) return -1;
            if (format[0] == '%') { format = format[1..]; continue; }
            if (format[0] is not ('s' or 'r' or 'a' or 'd' or 'f' or 'i')) return -1;
            int argument = args.Operand(position++, null);
            if (argument < 0) return -1;
            if (first < 0 && format[0] is 's' or 'r' or 'a') first = CredentialOrigin(argument, ingress, 7, ref budget);
            format = format[1..];
        }
        return position == args.PositionalCount ? first : -1;
    }

    private int CredentialOrigin(int node, Dictionary<int, PythonEvidence> ingress, int depth, ref int budget)
    {
        if (depth == 0 || --budget < 0) return -1;
        node = StableContainer(node);
        if (ingress.TryGetValue(node, out var direct) && direct.Captures?.GetValueOrDefault("name") is {} key &&
            CredentialKey(key.Text.Trim('\'', '"'))) return node;
        if (Kind(node) == "subscript")
        {
            int selector = Field(node, "subscript");
            if (Kind(selector) == "slice")
            {
                var slice = Text(selector).AsSpan().Trim();
                if (!slice.EndsWith(":".AsSpan()) ||
                    !int.TryParse(slice[..^1].Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _)) return -1;
                int value = StableValue(Field(node, "value"));
                return ingress.TryGetValue(value, out var origin) && origin.Captures?.GetValueOrDefault("name")?.Text.Trim('\'', '"')
                    is "Authorization" or "authorization" or "HTTP_AUTHORIZATION" ? value : -1;
            }
            if (String(selector) is {} field && CredentialKey(field) && RequestDocument(Field(node, "value"), ingress)) return node;
        }
        if (Kind(node) == "call")
        {
            int function = Field(node, "function");
            if (Kind(function) != "attribute" || Name(function, "attribute") != "get" ||
                String(Args(node).Operand(0, null)) is not {} field || !CredentialKey(field) ||
                !RequestDocument(Field(function, "object"), ingress)) return -1;
            return node;
        }
        var values = Kind(node) switch
        {
            "dictionary" when DictionaryItems(node) is {} items => items.Values,
            "tuple" or "list" => Children(node),
            "string" => Children(node).Where(item => Kind(item) == "interpolation" &&
                !Children(item).Any(child => Kind(child) is "format_specifier")).Select(item => Field(item, "expression")),
            "binary_operator" when Name(node, "operator") == "+" => new[] { Field(node, "left"), Field(node, "right") },
            _ => Enumerable.Empty<int>()
        };
        foreach (int value in values.Take(24))
            if (CredentialOrigin(value, ingress, depth - 1, ref budget) is >= 0 and var origin) return origin;
        return -1;
    }

    private bool RequestDocument(int node, Dictionary<int, PythonEvidence> ingress)
    {
        node = StableValue(node);
        return (ingress.TryGetValue(node, out var source) && source.Capability == "http_request_data" && source.Captures?.ContainsKey("name") != true ||
            objectBodyParameters.Contains(RouteParameterSource(node))) && !ContainerChanged(node);
    }

    private static bool CredentialKey(string name)
    {
        string field = name.Replace('-', '_').ToLowerInvariant();
        return field is "authorization" or "http_authorization" or "proxy_authorization" or "cookie" or "http_cookie" or "password" or
            "passwd" or "sessionid" or "csrf_token" or "token" or "api_key" or "x_api_key" or "secret" ||
            field.EndsWith("_api_key", StringComparison.Ordinal) || field.EndsWith("_token", StringComparison.Ordinal);
    }
}
