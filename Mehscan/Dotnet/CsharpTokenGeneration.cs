namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private void CollectGenerators()
    {
        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            if (Kind(fn) != "member_access_expression") continue;
            string method = Name(fn), receiver = Compact(Text(tree.Field(fn, "expression")));
            string? generator = method switch
            {
                "GetBytes" or "GetNonZeroBytes" when GeneratorType(call, receiver, "System.Security.Cryptography.RNGCryptoServiceProvider") => "csprng",
                "GetBytes" or "GetNonZeroBytes" or "GetInt32" or "Fill" or "GetHexString" or "GetString" or "GetItems"
                    when GeneratorType(call, receiver, "System.Security.Cryptography.RandomNumberGenerator") => "csprng",
                "Next" or "NextInt64" or "NextDouble" or "NextSingle" or "NextBytes" when GeneratorType(call, receiver, "System.Random") => "predictable-randomness",
                "NewGuid" when GeneratorType(call, receiver, "System.Guid") => "guid-suitability-review",
                _ => null
            };
            if (generator == null || TokenRole(call, method) is not {} role) continue;
            bool secure = generator == "csprng", guid = generator == "guid-suitability-review";
            List<string> tags = ["security-token", generator, secure ? "recommendation:control-present" : guid ? "recommendation:review-policy" : "recommendation:fix-application",
                "lifecycle-role:" + role, guid ? "not-a-predictability-claim" : "generator-classified"];
            if (guid) tags.Add("policy-occurrence:no-weak-decision");
            Crypto(call, guid ? "resource" : secure ? "validation" : WeakConfig, "random_generation", secure ? "security-token-csprng-control" :
                guid ? "security-token-guid-suitability-review" : "security-token-weak-randomness", "random_value", guid ? "CWE-330" : "CWE-338", [.. tags]);
        }
    }

    private bool GeneratorType(int site, string receiver, string canonical)
    {
        bool Matches(string actual)
        {
            if (actual.StartsWith("global::", StringComparison.Ordinal)) actual = actual[8..];
            if (actual == canonical) return true;
            string shortName = Terminal(canonical);
            return usings.Contains("using" + actual + "=" + canonical + ";") || actual == shortName && !declaredTypes.Contains(shortName) &&
                (usings.Contains("using" + canonical[..^(shortName.Length + 1)] + ";") || usings.Contains("usingglobal::" + canonical[..^(shortName.Length + 1)] + ";"));
        }
        if (Matches(receiver) || receiver.StartsWith("new", StringComparison.Ordinal) && receiver.EndsWith("()", StringComparison.Ordinal) && Matches(receiver[3..^2]) ||
            receiver.EndsWith(".Create()", StringComparison.Ordinal) && Matches(receiver[..^9]) ||
            receiver == "Random.Shared" && canonical == "System.Random" && Matches("Random")) return true;
        foreach (int n in CryptoLocals(site, receiver))
        {
            if (Matches(Text(tree.Field(tree[n].Parent, "type")).Trim())) return true;
            string value = Compact(Text(Initializer(n)));
            int arg = value.IndexOf('(');
            if (arg > 3 && value.StartsWith("new", StringComparison.Ordinal) && Matches(value[3..arg])) return true;
            int factory = value.IndexOf(".Create(", StringComparison.Ordinal);
            if (factory > 0 && Matches(value[..factory])) return true;
        }
        return false;
    }

    private string? TokenRole(int call, string generator)
    {
        foreach (int a in tree.Ancestors(call).TakeWhile(a => Kind(a) is not ("block" or "method_declaration")))
            if (DirectRole(a) is {} direct) return direct;
        int method = FindAncestor(call, "method_declaration");
        if (method >= 0 && tree.Ancestors(call).Any(a => Kind(a) is "return_statement" or "arrow_expression_clause") && Lifecycle(Name(method)) is {} returned)
            return returned;
        string? generated = generator is "NextBytes" or "Fill" or "GetBytes" or "GetNonZeroBytes" ?
            Compact(Text(Named(tree.Field(call, "arguments")).FirstOrDefault(-1))) :
            tree.Ancestors(call).Select(a => Kind(a) switch {
                "variable_declarator" => Name(a), "assignment_expression" => Compact(Text(tree.Field(a, "left"))), _ => ""
            }).FirstOrDefault(Identifier);
        if (generated == null || !Identifier(generated)) return null;
        if (Lifecycle(generated) is {} named) return named;
        int end = method >= 0 ? tree[method].Next : tree.Count;
        for (int n = call + 1; n < end; n++)
            if (tree[n].Start > tree[call].Start && Kind(n) is "variable_declarator" or "assignment_expression" or "invocation_expression" or "argument" &&
                Text(n).Contains(generated, StringComparison.Ordinal) && DirectRole(n) is {} consumed) return consumed;
        return null;

        string? DirectRole(int n) => Kind(n) switch
        {
            "variable_declarator" => Lifecycle(Name(n)),
            "assignment_expression" => Lifecycle(Text(tree.Field(n, "left"))),
            "invocation_expression" => Lifecycle(Text(tree.Field(n, "function"))),
            "argument" => Lifecycle(Text(tree.Field(tree[tree[n].Parent].Parent, "function"))),
            _ => null
        };
    }

    private static string? Lifecycle(string text)
    {
        bool credential = false, reset = false, recovery = false, invite = false, verify = false, approve = false;
        int start = 0;
        for (int i = 0; i <= text.Length; i++)
        {
            bool separator = i == text.Length || !char.IsAsciiLetterOrDigit(text[i]);
            if (!separator && !(i > start && char.IsAsciiLetterUpper(text[i]) && (char.IsAsciiLetterLower(text[i - 1]) || char.IsAsciiDigit(text[i - 1])))) continue;
            if (i > start)
                switch (text[start..i].ToLowerInvariant())
                {
                    case "code": case "token": credential = true; break;
                    case "reset": reset = true; break;
                    case "recover": case "recovery": recovery = true; break;
                    case "invite": case "invitation": invite = true; break;
                    case "verify": case "verification": case "confirm": case "confirmation": verify = true; break;
                    case "approve": case "approval": approve = true; break;
                }
            start = separator ? i + 1 : i;
        }
        return !credential ? null : reset ? "password-reset" : recovery ? "account-recovery" : invite ? "invitation" : verify ? "verification" : approve ? "approval" : null;
    }
}
