namespace Mehscan;

internal sealed partial class RustProject
{
    private RustDocument[] sourceDocuments = [];
    private readonly System.Collections.Concurrent.ConcurrentDictionary<RustSite, Consumer> credentialConsumers = [];
    private sealed record Consumer(RustSite? Guard, RustSite? Validator, RustSite? Decode);

    internal (RustSite Guard, RustSite Validator, RustSite Decode)? CredentialConsumer(RustSite claims)
    {
        var consumer = credentialConsumers.GetOrAdd(claims, type =>
        {
            Consumer? result = null;
            foreach (var document in sourceDocuments)
            foreach (var match in document.CredentialConsumers(type))
            {
                if (result != null) return new(null, null, null);
                result = new(match.Guard, match.Validator, match.Decode);
            }
            return result ?? new(null, null, null);
        });
        return consumer.Guard is {} guard && consumer.Validator is {} validator && consumer.Decode is {} decode ?
            (guard, validator, decode) : null;
    }
}

internal sealed partial class RustDocument
{
    private const string CredentialRenewal = "rust-credential-renewal-review-marker";

    internal void CollectCredentialLifecycles(RustDocument[] documents)
    {
        if (source.Bytes.AsSpan().IndexOf("refresh_token"u8) < 0) return;
        foreach (int match in Within(0, "match_expression")) CollectCredentialRenewal(match, documents);
    }

    private void CollectCredentialRenewal(int match, RustDocument[] documents)
    {
        int function = Function(match), grant = Field(match, "value");
        if (Kind(function) != "function_item" || ParameterOrigin(grant, function, 0, allowCallDependencies: true) is not (>= 0 and var form) ||
            DeclaredType(Field(form, "type")) != "rocket::form::Form") return;
        foreach (int arm in Children(Field(match, "body")))
        {
            if (Kind(arm) != "match_arm" ||
                !Within(Field(arm, "pattern"), "string_literal").Append(Field(arm, "pattern")).Any(n => String(n) == "refresh_token"))
                continue;
            var call = Site(UnwrapStatement(Field(arm, "value")));
            if (CallDefinition(call) is not {} helper || !documents.Contains(helper.Document) || helper.Document.definitions == null) continue;
            var parameters = helper.Document.Children(helper.Document.Field(helper.Node, "parameters")).Where(n => helper.Document.Kind(n) == "parameter").ToArray();
            if (parameters.Length != call.Arguments.Length) continue;
            for (int slot = 0; slot < parameters.Length; slot++)
            {
                if (ParameterOrigin(call.Arg(slot), function, 0, allowCallDependencies: true) != form) continue;
                helper.Document.CollectIssuance(helper.Node, parameters[slot], Match(arm), Match(call.Node));
            }
        }
    }

    private void CollectIssuance(int helper, int grant, SourceMatch arm, SourceMatch caller)
    {
        if (Available(helper).State != "always") return;
        foreach (var issue in CallsIn(helper))
        {
            if (!FeedsReturnedValue(issue.Node, helper) || Kind(issue.Receiver) != "identifier" || Lookup(issue.Receiver, Text(issue.Receiver)) is not { Value: >= 0 } record ||
                !Stable(record, issue.Receiver) || CallDefinition(issue) is not {} issuer || IssuerClaims(issuer) is not {} signed) continue;
            var load = Site(PeelValueWrappers(record.Value));
            if (CallDefinition(load) is not {} lookup || !lookup.Document.ReadsRow(lookup.Node, 0)) continue;
            int supplied = load.Arguments.FirstOrDefault(a => FieldFromGrant(a, grant, helper), -1);
            if (supplied < 0 || project.CredentialConsumer(signed.Claims) is not {} consumer) continue;
            AddEvidence(issue.Node, CredentialRenewal, "sensitive_operation", "authentication",
                Operands(("effect", issue.Node), ("credential_exchange_definition", helper), ("credential_consumer", load.Node),
                    ("credential_renewal_operand", supplied)), ["CWE-613"],
                ["review-admission-marker", "review-invariant:credential-lifecycle", "credential-renewal"],
                "medium", "mehscan Rust credential lifecycle relationship 1", 1, null,
                new()
                {
                    ["credential_renewal_grant"] = arm,
                    ["controller_call"] = caller,
                    ["credential_consumer_definition"] = lookup.Document.Match(lookup.Node),
                    ["authority_issuer_definition"] = issuer.Document.Match(issuer.Node),
                    ["issued_claims"] = signed.Claims.Document.Match(signed.Claims.Node),
                    ["crypto_source_0"] = signed.Encode.Document.Match(signed.Encode.Node),
                    ["authority_consumer_definition"] = consumer.Guard.Document.Match(consumer.Guard.Node),
                    ["token_validator_definition"] = consumer.Validator.Document.Match(consumer.Validator.Node),
                    ["crypto_source_1"] = consumer.Decode.Document.Match(consumer.Decode.Node)
                });
        }
    }

    private bool FeedsReturnedValue(int operation, int function)
    {
        int body = Field(function, "body");
        int tail = Children(body).LastOrDefault(-1);
        // A semicolon-terminated expression has no function return value.
        if (Kind(tail) == "expression_statement" && tree.Children(tail).All(n => Kind(n) != ";"))
            tail = Children(tail).FirstOrDefault(-1);
        if (Kind(tail) == "expression_statement" && Kind(Children(tail).FirstOrDefault(-1)) != "return_expression") tail = -1;
        if (Kind(tail) is "let_declaration" or "return_expression") tail = -1;
        if (DependsOn(tail, operation, 0)) return true;
        return Within(body, "return_expression").Any(result => Function(result) == function &&
            DependsOn(Children(result).FirstOrDefault(-1), operation, 0));
    }

    private bool DependsOn(int expression, int operation, int depth)
    {
        if (depth >= FlowDepth || expression < 0) return false;
        if (Inside(operation, expression)) return true;
        foreach (int use in Within(expression, "identifier").Prepend(expression))
        {
            if (Kind(use) != "identifier" || Lookup(use, Text(use)) is not {} binding || !Stable(binding, use)) continue;
            int value = binding.Value >= 0 ? binding.Value : Field(binding.Site, "value");
            if (value < 0 || value >= use) continue;
            if (DependsOn(value, operation, depth + 1)) return true;
        }
        return false;
    }

    private bool FieldFromGrant(int expression, int grant, int helper)
    {
        int n = PeelValueWrappers(expression);
        return Kind(n) == "field_expression" && Named(n, "field") == "refresh_token" &&
            ParameterOrigin(Field(n, "value"), helper, 0) == grant;
    }

    private (RustSite Claims, RustSite Encode)? IssuerClaims(RustSite issuer)
    {
        var doc = issuer.Document;
        foreach (var call in doc.CallsIn(issuer.Node))
        {
            if (!doc.FeedsReturnedValue(call.Node, issuer.Node)) continue;
            if (doc.CallPath(call) == "jsonwebtoken::encode" && doc.OwnerOf(call.Arg(1)) is {} inlineClaims)
                return (inlineClaims, new(doc, call.Node));
            if (call.Receiver >= 0 || doc.CallDefinition(call) is not {} sign) continue;
            var inputs = sign.Document.Children(sign.Document.Field(sign.Node, "parameters")).Where(n => sign.Document.Kind(n) == "parameter").ToArray();
            if (inputs.Length != call.Arguments.Length) continue;
            foreach (var encode in sign.Document.CallsIn(sign.Node))
            {
                if (sign.Document.CallPath(encode) != "jsonwebtoken::encode" || !sign.Document.FeedsReturnedValue(encode.Node, sign.Node)) continue;
                int slot = Array.IndexOf(inputs, sign.Document.ParameterOrigin(encode.Arg(1), sign.Node, 0));
                if (slot >= 0 && doc.OwnerOf(call.Arg(slot)) is {} claims &&
                    sign.Document.ModelFromType(sign.Document.Field(inputs[slot], "type"), 0) == claims)
                    return (claims, new(sign.Document, encode.Node));
            }
        }
        return null;
    }

    internal IEnumerable<(RustSite Guard, RustSite Validator, RustSite Decode)> CredentialConsumers(RustSite claims)
    {
        if (source.Bytes.AsSpan().IndexOf("FromRequest"u8) < 0) yield break;
        foreach (int guard in functions)
        {
            int impl = Ancestor(guard, "impl_item"), trait = Field(impl, "trait");
            if (Named(guard, "name") != "from_request" || Available(guard).State != "always" ||
                Canonical(guard, TypeSpelling(trait), localValue: false) != "rocket::request::FromRequest") continue;
            foreach (var call in CallsIn(guard))
            {
                if (CallDefinition(call) is not {} validator || validator.Document.ResultModel(validator.Node) != claims) continue;
                if (JwtDecoder(validator, 0) is {} decoder) yield return (new(this, guard), validator, decoder);
            }
        }
    }

    private RustSite? JwtDecoder(RustSite routine, int depth)
    {
        if (depth >= 3) return null;
        var doc = routine.Document;
        foreach (var call in doc.CallsIn(routine.Node))
        {
            if (doc.CallPath(call) == "jsonwebtoken::decode") return new(doc, call.Node);
            if (call.Receiver < 0 && doc.CallDefinition(call) is {} helper && JwtDecoder(helper, depth + 1) is {} decoder) return decoder;
        }
        return null;
    }
}
