namespace Mehscan;

internal sealed partial class PhpDocument
{
    private void Curl(int call, string function, int[] args)
    {
        int handle = args[0];
        int creation = Kind(handle) == "variable_name" ? ValueAt(handle, call) : handle;
        if (Kind(creation) != "function_call_expression" || Resolve(Field(creation, "function"), true) != "curl_init" ||
            Arguments(creation) is not {} init) return;
        if (function == "curl_setopt")
        {
            if (args.Length != 3 || Text(args[1]) is not ("CURLOPT_SSL_VERIFYPEER" or "CURLOPT_SSL_VERIFYHOST")) return;
            var literal = Literal(args[2]).Value;
            bool disabled = literal is BooleanLiteral { Value: false } or NumberLiteral { Value: "0" } ||
                Text(args[1]) == "CURLOPT_SSL_VERIFYHOST" && literal is NumberLiteral { Value: "1" };
            bool enabled = Text(args[1]) == "CURLOPT_SSL_VERIFYPEER"
                ? literal is BooleanLiteral { Value: true } or NumberLiteral { Value: "1" }
                : literal is NumberLiteral { Value: "2" };
            bool https = init.Length != 0 && FixedText(init[0])?.StartsWith("https://", StringComparison.OrdinalIgnoreCase) == true;
            Emit("php-curl-tls-validation", call, new() { ["handle"] = handle, ["option"] = args[1], ["value"] = args[2] },
                function, enabled ? [EnabledCurlVerification] : disabled && https ? null : [RelationshipResearch]);
            return;
        }

        int endpoint = init.Length > 0 ? init[0] : -1;
        if (Kind(handle) == "variable_name" && callsByScope.TryGetValue(Scope(call), out var scopeCalls))
        {
            string name = Text(handle);
            int start = scopeCalls.BinarySearch(creation);
            int budget = 64;
            for (int i = Math.Max(0, start + 1); i < scopeCalls.Count && scopeCalls[i] < call; i++)
            {
                int prior = scopeCalls[i];
                if (--budget == 0) { endpoint = -1; break; }
                var priorArgs = Arguments(prior);
                if (priorArgs == null)
                {
                    if (Children(Field(prior, "arguments")).Any(argument => Children(argument).Any(n => Kind(n) == "variable_name" && Text(n) == name)))
                        endpoint = -1;
                    continue;
                }
                if (!priorArgs.Any(value => Kind(value) == "variable_name" && Text(value) == name)) continue;
                string? api = Resolve(Field(prior, "function"), true);
                if (api == "curl_setopt" && priorArgs.Length == 3 && Text(priorArgs[0]) == name && Kind(priorArgs[1]) == "name")
                {
                    if (Text(priorArgs[1]) == "CURLOPT_URL") endpoint = MandatoryBefore(prior, call) ? priorArgs[2] : -1;
                    else if (!Text(priorArgs[1]).StartsWith("CURLOPT_", StringComparison.Ordinal)) endpoint = -1;
                }
                else if (api is not ("curl_exec" or "curl_getinfo" or "curl_error" or "curl_errno")) endpoint = -1;
            }
        }
        var operands = new Dictionary<string, int> { ["handle"] = handle };
        if (endpoint >= 0) operands.Add("endpoint", endpoint);
        Emit("php-curl-request", call, operands, function, endpoint < 0 ? [RelationshipResearch] : null);
    }

    internal const string EnabledCurlVerification = "php-curl-verification-enabled-at-call";
}
