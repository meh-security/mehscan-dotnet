namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private const string Https = "javax.net.ssl.HttpsURLConnection";
    private const string SslContext = "javax.net.ssl.SSLContext";

    private void EnrichPolicies()
    {
        var policies = observations.Where(o => o.Value.Item.RuleId is
            "kotlin-tls-default-policy" or "kotlin-tls-trust-context" or "kotlin-auth0-jwt-decode" or "kotlin-auth0-jwt-verify" or
            "kotlin-auth0-jwt-token-generation").ToArray();
        if (policies.Length == 0) return;
        var verifiers = PoliciesByCallable(o => o.Item.RuleId == "kotlin-auth0-jwt-verify");
        var consumers = PoliciesByCallable(o => o.Item.RuleId == "kotlin-url-connection-consumer");
        var defaults = PoliciesByCallable(o => o.Item.RuleId == "kotlin-tls-default-policy");

        foreach (var (key, observation) in policies)
        {
            var item = observation.Item;
            int owner = Callable(observation.Node);
            if (owner < 0 || tree[owner].End - tree[owner].Start > 16384) continue;
            List<OperandFact> facts = item.Context.OperandFacts?.ToList() ?? [];
            switch (item.RuleId)
            {
                case "kotlin-tls-default-policy":
                    AddTlsDefaultFacts(observation.Node, defaults[owner], consumers[owner], facts);
                    break;
                case "kotlin-tls-trust-context":
                    AddTlsTrustFacts(observation.Node, facts);
                    break;
                case "kotlin-auth0-jwt-decode":
                    AddJwtDecodeFacts(observation, verifiers[owner], facts);
                    break;
                case "kotlin-auth0-jwt-verify":
                    AddJwtVerifierFacts(observation.Node, facts);
                    break;
                case "kotlin-auth0-jwt-token-generation":
                    AddJwtLifetimeFacts(observation.Node, facts);
                    break;
            }
            if (facts.Count != (item.Context.OperandFacts?.Length ?? 0))
                observations[key] = observation with { Item = item with { Context = item.Context with { OperandFacts = [.. facts] } } };
        }

        ILookup<int, Observation> PoliciesByCallable(Func<Observation, bool> filter) =>
            observations.Values.Where(filter).OrderBy(o => o.Node).ToLookup(o => Callable(o.Node));
    }

    private void AddTlsDefaultFacts(int setter, IEnumerable<Observation> defaults, IEnumerable<Observation> consumers, List<OperandFact> facts)
    {
        if (ReadCall(setter) is not { Arguments: [var policy] } setting) return;
        bool context = setting.Method == "setDefault";
        bool verifier = setting.Method == "setDefaultHostnameVerifier";
        string getter = context ? "getDefault" : verifier ? "getDefaultHostnameVerifier" : "getDefaultSSLSocketFactory";
        string contract = context
            ? "SSLContext.setDefault changes subsequent SSLContext.getDefault calls. Clients holding earlier contexts or factories keep those references."
            : "HttpsURLConnection copies its default hostname verifier and socket factory at connection creation. Instance overrides can replace the copies.";
        AddPolicy(facts, "kotlin_tls_policy", policy, "Exact installed argument", contract);
        if (ReadCall(LocalOrigin(policy)) is { Arguments: [], NamedArguments: false } saved && saved.Method == getter &&
            Static(saved.Receiver, context ? SslContext : Https, LocalOrigin(policy)) && LocalOrigin(policy) < setter)
            AddPolicy(facts, "kotlin_tls_policy", LocalOrigin(policy), "Earlier captured default", "The setter receives the earlier captured reference.");

        int block = Statements(setter);
        foreach (var consumer in consumers.Where(c => c.Node > setter).Take(8))
        {
            int receiver = ReadCall(consumer.Node)?.Receiver ?? Receiver(consumer.Node);
            if (!Is(receiver, Https)) continue;
            int opened = LocalOrigin(receiver);
            if (ReadCall(opened) is not { Method: "openConnection", NamedArguments: false, Arguments: [] }) continue;
            if (!context && opened < setter)
                AddPolicy(facts, "kotlin_tls_connection", opened, "Connection created before this setter",
                    "This setter cannot retroactively update the existing instance. Check its own factory or verifier.");
            else if (!context && block >= 0 && Statements(opened) == block &&
                !defaults.Any(d => d.Node > setter && d.Node < opened && ReadCall(d.Node)?.Method == setting.Method))
                AddPolicy(facts, "kotlin_tls_connection", opened, "Connection created after this setter in the same block",
                    "The new instance can copy this default. Check later instance mutation, other writers and eventual use.");
            int lastOverride = -1;
            int scope = Callable(receiver);
            for (int n = opened + 1; n < consumer.Node; n++)
            {
                if (Kind(n) != "assignment" || Callable(n) != scope || !Valid(n)) continue;
                int left = Named(n).FirstOrDefault(-1);
                if (Member(left) == (verifier ? "hostnameVerifier" : "sslSocketFactory") && LocalOrigin(Receiver(left)) == opened)
                    lastOverride = n;
            }
            if (lastOverride < 0) continue;
            int value = Named(lastOverride).LastOrDefault(-1);
            int factory = LocalOrigin(value);
            int defaultContext = LocalOrigin(Receiver(factory));
            bool readsDefault = context && defaultContext > setter && Statements(defaultContext) == block &&
                Member(factory) == "socketFactory" && ReadCall(defaultContext) is { Method: "getDefault", Arguments: [], NamedArguments: false } read &&
                Static(read.Receiver, SslContext, defaultContext) &&
                !defaults.Any(d => d.Node > setter && d.Node < defaultContext && ReadCall(d.Node)?.Method == setting.Method);
            AddPolicy(facts, "kotlin_tls_connection", lastOverride, readsDefault ? "Instance uses a subsequent default context read" : "Instance policy override",
                "This assignment targets the consumed connection. Verify branch execution and absence of subsequent changes.");
        }
    }

    private void AddTlsTrustFacts(int init, List<OperandFact> facts)
    {
        if (ReadCall(init) is not { Arguments: [_, var managers, _] }) return;
        AddPolicy(facts, "kotlin_tls_policy", managers, "Exact trust-manager argument",
            "Null requests provider defaults. SunJSSE uses the first X509TrustManager, including extended subtypes, rather than composing all managers.");
    }

    private void AddJwtDecodeFacts(Observation decode, IEnumerable<Observation> verifiers, List<OperandFact> facts)
    {
        if (!decode.Operands.TryGetValue("token", out int token) || StableBinding(token) is not {} decoded) return;
        foreach (var verification in verifiers.Take(12))
        {
            if (!verification.Operands.TryGetValue("token", out int verified) || StableBinding(verified) != decoded) continue;
            bool caught = tree.Ancestors(verification.Node).TakeWhile(n => !IsCallable(n))
                .Any(n => Kind(n) == "try_expression" && Child(n, "catch_block") >= 0);
            string order = verification.Node < decode.Node ? "before decoding" : "after decoding";
            AddPolicy(facts, "kotlin_jwt_same_token", verification.Node, "The verifier receives the same token binding " + order,
                caught ? "A surrounding catch is present. Check whether it intercepts verification failure and whether failure rejects the operation." :
                    "Check that verification failure prevents claim use and that the configured verifier authenticates the token.");
        }
    }

    private Binding? StableBinding(int n) => Lookup(LocalOrigin(n)) is { Mutable: false, Member: false } binding && !Changed(binding, n)
        ? binding : null;

    private void AddJwtVerifierFacts(int verify, List<OperandFact> facts)
    {
        if (ReadCall(verify) is not { Receiver: >= 0 } call ||
            ReadCall(LocalOrigin(call.Receiver)) is not { Method: "build", NamedArguments: false } verifier) return;
        int chain = LocalOrigin(verifier.Receiver);
        for (int depth = 0; depth < MaxDepth && ReadCall(chain) is { NamedArguments: false } hop; depth++)
        {
            if (hop.Method == "require" && hop.Arguments is [var algorithm] && Static(hop.Receiver, Jwt, chain))
            {
                bool none = ReadCall(LocalOrigin(algorithm)) is { Method: "none", Arguments: [], NamedArguments: false } factory &&
                    Static(factory.Receiver, "com.auth0.jwt.algorithms.Algorithm", LocalOrigin(algorithm));
                AddPolicy(facts, "kotlin_jwt_policy", algorithm, none ? "Algorithm.none on the bound verifier" : "Algorithm on the bound verifier",
                    none ? "The none algorithm supplies no signature authentication." : "Verify key ownership, algorithm and effective claim requirements.");
                return;
            }
            if (!hop.Method.StartsWith("with", StringComparison.Ordinal) && !hop.Method.StartsWith("accept", StringComparison.Ordinal)) break;
            chain = LocalOrigin(hop.Receiver);
        }
    }

    private void AddJwtLifetimeFacts(int sign, List<OperandFact> facts)
    {
        if (ReadCall(sign) is not { Receiver: >= 0 } call) return;
        int builder = LocalOrigin(call.Receiver);
        for (int depth = 0; depth < MaxDepth && ReadCall(builder) is { NamedArguments: false } hop; depth++)
        {
            if (hop.Method is "withExpiresAt" or "withPayload" ||
                hop.Method == "withClaim" && hop.Arguments is [var name, _] && Literal(name).Value is StringLiteral { Value: "exp" })
            {
                AddPolicy(facts, "kotlin_jwt_policy", builder, "Last visible expiry-affecting operation on the signed chain",
                    "Check the effective exp value, subsequent mutation outside the chain and the consumer's lifetime requirement.");
                return;
            }
            if (!hop.Method.StartsWith("with", StringComparison.Ordinal)) break;
            builder = LocalOrigin(hop.Receiver);
        }
    }

    private int Statements(int n) => tree.Ancestors(n).FirstOrDefault(p => Kind(p) == "statements", -1);

    private void AddPolicy(List<OperandFact> facts, string role, int node, string value, string check)
    {
        if (Valid(node)) facts.Add(new(role, "query_structure", Locate(node), value, [check]));
    }
}
