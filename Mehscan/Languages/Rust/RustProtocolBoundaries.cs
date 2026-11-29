namespace Mehscan;

internal sealed partial class RustDocument
{
    private static bool HeaderMap(string type) => type is "http::HeaderMap" or "http::header::HeaderMap" or
        "reqwest::header::HeaderMap" or "reqwest::blocking::header::HeaderMap";

    private string? HeaderName(int node)
    {
        if (String(node) is {} name) return name.ToLowerInvariant();
        string canonical = Canonical(node, Text(node));
        if (!canonical.StartsWith("http::header::", StringComparison.Ordinal) && !canonical.StartsWith("reqwest::header::", StringComparison.Ordinal))
            return null;
        return LastSegment(canonical).ToLowerInvariant().Replace('_', '-');
    }

    private void CollectProtocolBoundary(Call call, int function)
    {
        if (call.Method == "default_headers" && BuilderType(call.Receiver) is "reqwest::ClientBuilder" or "reqwest::blocking::ClientBuilder" &&
            Unwrap(call.Arg(0)) is >= 0 and var headers && HeaderMap(Type(headers)) &&
            Kind(headers) == "identifier" && Lookup(headers, Text(headers)) is {} binding && Stable(binding, headers))
        {
            foreach (int n in calls)
            {
                if (n >= call.Node) break;
                if (Function(n) != function || !Admitted(n) || Reachable(n).State == "unreachable") continue;
                var insertion = Site(n);
                if (insertion.Method != "insert" || insertion.Arg(1) < 0 || Kind(insertion.Receiver) != "identifier" ||
                    Lookup(insertion.Receiver, Text(insertion.Receiver)) != binding ||
                    HeaderName(insertion.Arg(0)) is not ("authorization" or "proxy-authorization" or "cookie" or "x-api-key" or "x-auth-token"))
                    continue;
                Marker(call.Node, "rust-default-credential-header-review", "credential_material",
                    Operands(("credential_header_insert", n), ("header_map_binding", binding.Site), ("client_builder", call.Receiver),
                        ("credential_definition", function)), ["CWE-201"], "rust-protocol-credential-obligation");
                break;
            }
        }

        if (call.Method != "write_all" || Type(call.Receiver) is not ("std::net::TcpStream" or "tokio::net::TcpStream") ||
            ParameterOrigin(call.Arg(0), function, 0) < 0) return;
        var reads = new Dictionary<Binding, (int Length, int Transfer)>();
        foreach (int n in calls)
        {
            if (n >= call.Node) break;
            if (Function(n) != function || !Admitted(n) || Reachable(n).State == "unreachable") continue;
            var read = Site(n);
            if (read.Method != "get" || !HeaderMap(Type(read.Receiver))) continue;
            int receiver = Unwrap(read.Receiver);
            var access = Site(receiver);
            if (access.Method == "headers") receiver = Unwrap(access.Receiver);
            if (Kind(receiver) != "identifier" || Lookup(receiver, Text(receiver)) is not {} owner || !Stable(owner, receiver)) continue;
            (int Length, int Transfer) evidence = reads.GetValueOrDefault(owner, (-1, -1));
            switch (HeaderName(read.Arg(0)))
            {
                case "content-length": evidence.Length = n; break;
                case "transfer-encoding": evidence.Transfer = n; break;
                default: continue;
            }
            reads[owner] = evidence;
            if (evidence.Length < 0 || evidence.Transfer < 0) continue;
            Marker(call.Node, "rust-http-framing-forward-review", "resource_access",
                Operands(("content_length_read", evidence.Length), ("transfer_encoding_read", evidence.Transfer), ("forward_call", call.Node),
                    ("wire", call.Arg(0)), ("forward_definition", function)), ["CWE-444"], "rust-protocol-credential-obligation");
            break;
        }
    }

    private void CollectCredentialOutput(int n)
    {
        string macro = Macro(n);
        if (!Admitted(n) || macro is not ("print" or "println" or "eprint" or "eprintln" or "dbg")) return;
        int function = Function(n);
        if (Kind(function) != "function_item" || Reachable(n).State == "unreachable") return;
        int tokens = Children(n).LastOrDefault(-1);
        var arguments = Children(tokens).ToArray();
        if (arguments.Length == 0) return;
        if (macro != "dbg")
        {
            if (String(arguments[0]) is not {} format) return;
            foreach (string name in FormatNames(format))
                if (Lookup(n, name) is { Value: >= 0 } binding && Stable(binding, n) && TokenOrigin(binding.Value) is >= 0 and var origin)
                {
                    Emit(origin, binding.Name);
                    return;
                }
            // Positional token detection is limited to a single identifier argument.
            var punctuation = tree.Children(tokens).Where(part => !tree[part].Extra).ToArray();
            if (punctuation is not [_, _, var comma, var argument, _] || Kind(comma) != "," || Kind(argument) != "identifier") return;
            arguments = [argument];
        }
        if (arguments is [var value] && Kind(value) == "identifier" && TokenOrigin(value) is >= 0 and var generator)
            Emit(generator, value);

        int TokenOrigin(int value)
        {
            var call = Site(CallOrigin(value, 0));
            if (IsValueMethod(call.Method) && call.Receiver >= 0) call = Site(CallOrigin(call.Receiver, 0));
            return call.Function >= 0 && CallPath(call) == "jsonwebtoken::encode" ? call.Node : -1;
        }

        void Emit(int generator, int token) => Marker(n, "rust-generated-credential-output-review", "credential_material",
            Operands(("credential_generation", generator), ("credential_output", n), ("credential_value", token), ("credential_definition", function)),
            ["CWE-532"], "rust-protocol-credential-obligation");
    }
}
