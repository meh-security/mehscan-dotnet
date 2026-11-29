namespace Mehscan;

internal sealed partial class NativeDocument
{
    private IEnumerable<DrogonDecoder> DrogonDecoderDefinitions()
    {
        foreach (int function in Within(0, "function_definition"))
        {
            if (Available(function).State == "excluded") continue;
            string name = QualifiedDefinition(function);
            if (name.Length > 0) yield return new(this, name, function);
        }
    }

    private bool ReturnsVerifiedJwt(int function)
    {
        int body = Field(function, "body");
        if (!Flag(body, "decode"u8) || !Flag(body, "verify"u8) || !WellFormed(function) || FileLocalFunction(function) ||
            Available(function).State != "always" || FunctionParameters(function) is not [var parameter] ||
            !Scopes().TryGetValue(function, out var sites)) return false;
        foreach (var verification in sites.Calls)
        {
            if (!IsStraightStatement(verification.Node, body) || !TryJwtVerification(sites, verification, out int token, out var decode) ||
                !SameLocal(decode.Arg(0), DeclaratorNode(Field(parameter, "declarator")))) continue;
            var exits = Within(function, "return_statement").Where(n => Function(n) == function && Applicable(n)).ToArray();
            if (exits.Length != 0 && exits.All(n => n > verification.Node && SameLocal(SingleOperand(n), token) &&
                Covers(verification.Node, n) && Dominates(verification.Node, n) &&
                Unchanged(sites, token, verification.Node, n) && NoCallCanChange(sites, token, verification.Node, n))) return true;
        }
        return false;
    }

    private IEnumerable<VerifiedDrogonFilter> DrogonFilters(HashSet<string> decoders)
    {
        if (!HasText("FilterChainCallback"u8) || decoders.Count == 0 && !HasText("jwt::"u8)) yield break;
        foreach (var (function, sites) in Scopes())
        {
            string name = QualifiedDefinition(function);
            if (!name.EndsWith("::doFilter", StringComparison.Ordinal) || Available(function).State != "always") continue;
            int[] parameters = FunctionParameters(function);
            int request = DrogonParameter(parameters, "HttpRequestPtr"u8), next = DrogonParameter(parameters, "FilterChainCallback"u8);
            if (request < 0 || next < 0) continue;
            var successes = sites.Calls.Where(c => SameLocal(c.Callee, next) && Applicable(c.Node)).ToArray();
            if (successes is not [var success] || Flow.At(success.Node).State != "reachable") continue;
            int block = Ancestor(success.Node, "compound_statement");
            foreach (var verification in sites.Calls)
            {
                if (!VerifyJwt(sites, request, verification, decoders, out int decoded) || !Applicable(verification.Node) ||
                    !Dominates(verification.Node, success.Node) || !Covers(verification.Node, success.Node) ||
                    Ancestor(verification.Node, "compound_statement") != block || !IsStraightStatement(success.Node, block)) continue;
                var keys = new Dictionary<string, int>(StringComparer.Ordinal);
                foreach (var write in sites.Calls)
                {
                    if (write.Node <= verification.Node || write.Node >= success.Node || !Applicable(write.Node) ||
                        !Member(write, out int receiver, out string method) || !DrogonAttributes(receiver, request)) continue;
                    if (method == "clear") { keys.Clear(); continue; }
                    if (method is not ("insert" or "erase")) continue;
                    if (Literals.Evaluate(write.Arg(0)).Value is not StringLiteral { Value: var attribute }) { keys.Clear(); continue; }
                    keys.Remove(attribute);
                    if (method != "insert" || write.Args is not [_, var value] || !IsStraightStatement(write.Node, block) ||
                        !Covers(write.Node, success.Node)) continue;
                    int claim = JwtClaim(sites, value, decoded);
                    if (claim >= 0) keys.Add(attribute, claim);
                }
                yield return new(this, name[..^"::doFilter".Length], verification.Node, keys);
                break;
            }
        }
    }

    private int DrogonParameter(int[] parameters, ReadOnlySpan<byte> type)
    {
        foreach (int parameter in parameters)
            if (Flag(Field(parameter, "type"), type) && DeclaratorNode(Field(parameter, "declarator")) is >= 0 and var id)
                return id;
        return -1;
    }

    private bool VerifyJwt(FunctionSites sites, int request, Call verification, HashSet<string> decoders, out int decoded)
    {
        decoded = -1;
        int block = Ancestor(verification.Node, "compound_statement");
        if (IsStraightStatement(verification.Node, block) && TryJwtVerification(sites, verification, out int token, out var decode) &&
            AuthorizationHeader(sites, decode.Arg(0), request))
        {
            decoded = token;
            return true;
        }
        int initializer = Parent(verification.Node);
        if (Kind(initializer) != "init_declarator" || Field(initializer, "value") != verification.Node ||
            Parent(Parent(initializer)) != block || verification.Args is not [var header] ||
            !Member(verification, out int receiver, out string method) || !NativeCallIndex.Identifier(method) ||
            !AuthorizationHeader(sites, header, request)) return false;
        int binding = Kind(receiver) == "identifier" ? Names.BindingDeclaration(receiver, Text(receiver)) : -1;
        int owner = Kind(binding) == "init_declarator" ? Parent(binding) : binding;
        int name = Field(owner, "type");
        if (Kind(name) is not ("type_identifier" or "qualified_identifier")) return false;
        string? selected = Names.OwnedProjectName(name, Text(name), n => decoders.Contains(n + "::" + method), types: true);
        if (selected == null) return false;
        decoded = DeclaratorNode(Field(initializer, "declarator"));
        return decoded >= 0;
    }

    private bool TryJwtVerification(FunctionSites sites, Call verification, out int token, out Call decode)
    {
        token = -1;
        decode = default;
        if (!Member(verification, out int receiver, out string method) || method != "verify" ||
            verification.Args is not [var value]) return false;
        int verifier = LocalInitializer(sites, receiver);
        int builder = verifier < 0 ? receiver : Field(verifier, "value");
        int depth = 0;
        bool allowed = false;
        while (Kind(builder) == "call_expression" && depth++ < 8)
        {
            var call = Site(builder);
            if (call.Name is "jwt::verify" or "::jwt::verify") break;
            if (!Member(call, out builder, out string option)) return false;
            if (option != "allow_algorithm") continue;
            if (call.Args is not [var algorithm] || Kind(algorithm) != "call_expression" || Site(algorithm).Name.TrimStart(':') is not
                ("jwt::algorithm::hs256" or "jwt::algorithm::hs384" or "jwt::algorithm::hs512" or
                "jwt::algorithm::rs256" or "jwt::algorithm::rs384" or "jwt::algorithm::rs512" or
                "jwt::algorithm::es256" or "jwt::algorithm::es384" or "jwt::algorithm::es512" or
                "jwt::algorithm::ps256" or "jwt::algorithm::ps384" or "jwt::algorithm::ps512" or "jwt::algorithm::ed25519")) return false;
            allowed = true;
        }
        if (!allowed || Kind(builder) != "call_expression" || Site(builder).Name is not ("jwt::verify" or "::jwt::verify")) return false;
        int declaration = LocalInitializer(sites, value);
        if (Kind(Field(declaration, "value")) != "call_expression") return false;
        decode = Site(Field(declaration, "value"));
        if (decode.Name is not ("jwt::decode" or "::jwt::decode") || decode.Args.Length != 1 ||
            !Dominates(decode.Node, verification.Node) || !Covers(decode.Node, verification.Node) ||
            !NoCallCanChange(sites, value, decode.Node, verification.Node)) return false;
        token = value;
        return true;
    }

    private bool AuthorizationHeader(FunctionSites sites, int reading, int request)
    {
        int header = LocalInitializer(sites, reading);
        int get = header < 0 ? Unwrap(reading) : Field(header, "value");
        if (Kind(get) != "call_expression") return false;
        var callHeader = Site(get);
        return Member(callHeader, out int owner, out string operation) && operation == "getHeader" && SameLocal(request, owner) &&
            callHeader.Args is [var argument] && Literals.Evaluate(argument).Value is StringLiteral { Value: var name } &&
            name.Equals("Authorization", StringComparison.OrdinalIgnoreCase);
    }

    private bool DrogonAttributes(int node, int request) => Kind(node) == "call_expression" &&
        Member(Site(node), out int owner, out string name) && name == "attributes" && SameLocal(request, owner);

    private int JwtClaim(FunctionSites sites, int node, int decoded)
    {
        int initializer = LocalInitializer(sites, node);
        if (initializer >= 0) node = Field(initializer, "value");
        for (int depth = 0; depth < 4 && Kind(node) == "call_expression"; depth++)
        {
            var call = Site(node);
            if (!Member(call, out int owner, out string method)) break;
            if (method is "get_payload_claim" or "getPayloadClaim" && SameLocal(owner, decoded) && call.Args is [var key] &&
                Literals.Evaluate(key).Value is StringLiteral && LocalInitializer(sites, owner) >= 0 &&
                Unchanged(sites, decoded, Math.Min(owner, decoded), Math.Max(owner, decoded))) return node;
            node = owner;
        }
        return -1;
    }
}
