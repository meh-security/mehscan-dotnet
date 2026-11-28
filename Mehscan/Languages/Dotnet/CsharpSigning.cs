namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private void CollectEncryption()
    {
        for (int n = 0; n < tree.Count; n++)
        {
            if (Kind(n) != "assignment_expression") continue;
            string left = Compact(Text(tree.Field(n, "left")));
            int right = tree.Field(n, "right");
            if (left.EndsWith(".Mode", StringComparison.Ordinal) && Compact(Text(right)).EndsWith("CipherMode.ECB", StringComparison.Ordinal))
                Crypto(n, WeakConfig, "cryptographic_encryption", "aes-ecb-mode", "mode", "CWE-327", ["aes", "ecb", "weak-mode"]);
            else if (left.EndsWith(".IV", StringComparison.Ordinal))
            {
                bool random = CryptoRandom(n, right);
                if (random || CryptoConstant(right) || Zeroed(right))
                    Crypto(n, random ? "validation" : WeakConfig, "cryptographic_encryption", random ? "aes-random-iv-control" : "aes-constant-iv",
                        "iv", "CWE-329", ["aes", random ? "random-iv" : "constant-iv"]);
            }
        }
        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            if (Kind(fn) != "member_access_expression" || Name(fn) != "Encrypt") continue;
            string receiver = Compact(Text(tree.Field(fn, "expression")));
            if (!receiver.Contains("newAesGcm(") && !CryptoLocals(call, receiver).Any(n => Terminal(TypeName(Text(tree.Field(tree[n].Parent, "type")))) == "AesGcm")) continue;
            int nonce = Named(tree.Field(call, "arguments")).FirstOrDefault(-1);
            if (nonce < 0) continue;
            bool random = CryptoRandom(call, nonce);
            int value = CryptoInitializer(call, nonce);
            if (value < 0) value = nonce;
            if (!random && !CryptoConstant(value) && !Zeroed(value)) continue;
            Crypto(call, random ? "validation" : WeakConfig, "cryptographic_encryption", random ? "aes-gcm-random-nonce-control" : "aes-gcm-constant-nonce",
                "nonce", "CWE-323", ["aes-gcm", random ? "fresh-local-csprng-nonce" : "constant-nonce"]);
        }

        bool Zeroed(int value)
        {
            string text = Compact(Text(value));
            return text.StartsWith("newbyte[", StringComparison.Ordinal) && !text.Contains('{');
        }
    }

    private void CollectSigning()
    {
        Dictionary<int, DotnetEvidence> keys = [];
        foreach (int creation in creations)
        {
            string type = Terminal(TypeName(Text(tree.Field(creation, "type"))));
            if (type is "JwtSecurityToken" or "SecurityTokenDescriptor")
            {
                string text = Compact(Text(creation));
                bool expiry = text.Contains("expires:") || text.Contains("Expires=");
                Crypto(creation, expiry ? "validation" : "resource", "token_generation", expiry ? "jwt-expiry-control" : "jwt-missing-expiry-review",
                    "expiry", "CWE-613", ["jwt", "token-lifecycle", expiry ? "expiry-configured" : "expiry-contract-unresolved"]);
            }
            if (type != "SigningCredentials") continue;
            int key = Named(tree.Field(creation, "arguments")).FirstOrDefault(-1);
            if (key < 0) continue;
            int expression = CryptoInitializer(creation, key);
            if (expression < 0) expression = key;
            string raw = Compact(Text(expression));
            if (raw.Contains("Configuration[") || raw.Contains("GetEnvironmentVariable(") || raw.Contains("GetSection(") || raw.Contains("GetValue<") || raw.Contains("KeyVault")) continue;
            for (int n = expression; n < tree[expression].Next; n++)
            {
                int proof = SigningKeyProof(creation, n, 0);
                if (proof < 0) continue;
                var secret = Capture(n);
                var location = source.Locate(tree[creation].Start, tree[creation].End);
                int owner = EnclosingMethod(creation);
                var context = new DotnetContext(false, Reach(creation), (regions ??= new(source.Bytes)).At(tree[creation].Start, tree[creation].End));
                if (!keys.TryGetValue(n, out var input))
                {
                    const string keyRule = "csharp-hardcoded-jwt-signing-key";
                    input = new(EvidenceId.For(file.Relative, keyRule, tree[n].Start, tree[n].End), keyRule, "source", "credential_material",
                        location, owner < 0 ? null : Name(owner), new() { ["value"] = secret }, null, ["hardcoded-key"], "medium", new("ast", CryptoEngine, 2), context);
                    if (n != proof && secret.Location != Capture(proof).Location) input.Captures!.Add("key_definition", Capture(proof));
                    keys.Add(n, input);
                    Evidence.Add(input);
                }
                const string sinkRule = "csharp-jwt-signing-with-hardcoded-key";
                var sink = new DotnetEvidence(EvidenceId.For(file.Relative, sinkRule, tree[creation].Start, tree[creation].End), sinkRule, "sink", "token_generation",
                    location, owner < 0 ? null : Name(owner), new() { ["signing_key"] = secret }, ["CWE-321"], ["jwt", "signing", "hardcoded-key"],
                    "medium", new("ast", CryptoEngine, 2), context, [input.Id]);
                Evidence.Add(sink);
                if (Usable(input) && Usable(sink)) AddInputPath(input, sink, [Alias(creation, "hardcoded key reaches JWT signing")],
                    reason: "node_identity_boundary_relationship_is_syntactic");
                break;
            }
        }
    }

    private int SigningKeyProof(int site, int node, int depth)
    {
        if (depth > 4) return -1;
        if (Kind(node) == "string_literal" && Literal(node).Value is StringLiteral value && System.Text.Encoding.UTF8.GetByteCount(value.Value) >= 8) return node;
        string name = Compact(Text(node));
        if (!Identifier(name)) return -1;
        int local = CryptoInitializer(site, node);
        if (local >= 0) return SigningKeyProof(site, local, depth + 1);
        int field = -1;
        foreach (int n in ReceiverDeclarations(name))
        {
            if (Kind(n) != "variable_declarator" || FindAncestor(n, "field_declaration") is not (>= 0 and var declaration) ||
                !Compact(Text(declaration)).Contains("const") || Initializer(n) < 0) continue;
            if (field >= 0) return -1;
            field = n;
        }
        return field >= 0 && SigningKeyProof(site, Initializer(field), depth + 1) >= 0 ? tree.Field(field, "name") : -1;
    }
}
