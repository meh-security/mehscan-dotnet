namespace Mehscan;

internal sealed partial class KotlinDocument
{
    internal sealed record MutationSite(int First, int Last, string Symbol, string Effect, string[] Handlers);

    internal IEnumerable<MutationSite> MutationSites()
    {
        if (Path.EndsWith(".gradle.kts", StringComparison.OrdinalIgnoreCase)) yield break;
        projectTypes = TopLevelTypes.ToHashSet();
        for (int node = 1; node < tree.Count; node++)
        {
            if (Kind(node) == "function_declaration" &&
                HasAnnotation(node, Spring, "PostMapping", "PutMapping", "PatchMapping", "DeleteMapping"))
            {
                int owner = tree.Ancestors(node).FirstOrDefault(IsClass, -1);
                if ((HasAnnotation(owner, Spring, "RestController") || HasAnnotation(owner, "org.springframework.stereotype.", "Controller")) &&
                    MutationAt(node, Child(node, "function_body"), Text(Child(node, "simple_identifier"))) is {} spring)
                    yield return spring;
            }
            else if (Kind(node) == "call_expression" && TrailingLambda(node) is >= 0 and var lambda &&
                KtorMutationRoute(node) is {} route && MutationAt(node, lambda, route) is {} ktor)
            {
                yield return ktor;
            }
        }
    }

    private string? KtorMutationRoute(int node)
    {
        if (ReadCall(node) is not { Receiver: < 0 } call) return null;
        string verb = CanonicalShort(call.Method);
        if (verb is not ("post" or "put" or "patch" or "delete")) return null;
        int types = Child(Child(node, "call_suffix"), "type_arguments");
        string api = (types >= 0 ? KtorResources : KtorRouting) + verb;
        if (!Exact(call.Method, api, node, frameworkStars: true)) return null;
        int function = tree.Ancestors(node).FirstOrDefault(n => Kind(n) == "function_declaration", -1);
        if (function < 0 || KtorRoutingReceiver(node, function, KtorExtensionReceiver(function)) != Route) return null;
        string resource = Text(types);
        return resource.Length <= 96 ? verb + resource : verb;
    }

    private MutationSite? MutationAt(int anchor, int body, string symbol)
    {
        if (body < 0 || symbol.Length == 0 || tree[anchor].End - tree[anchor].Start > 16384 || !Valid(anchor)) return null;
        var handlers = new List<string>();
        string? effect = null;
        for (int node = body + 1; node < tree[body].Next; node++)
        {
            if (IsCallable(node))
            {
                if (!ImmediateMutationScope(node)) node = tree[node].Next - 1;
                continue;
            }
            if (ReadCall(node) is not { Receiver: >= 0 } call || MutationCallEffect(call.Method) is not {} observed ||
                !Valid(node) || Reach(node).State == "unreachable") continue;
            if (effect == null || observed == "delete" || effect == "update" && observed == "authorization-change") effect = observed;
            if (handlers.Count < 6 && !handlers.Contains(call.Method)) handlers.Add(call.Method);
        }
        return effect == null ? null : new(tree[anchor].Start, tree[anchor].End, symbol, effect, [.. handlers]);
    }

    private bool ImmediateMutationScope(int lambda)
    {
        if (Kind(lambda) != "lambda_literal" || imports.ContainsKey("let") || bindings.ContainsKey("let")) return false;
        int site = LambdaCall(lambda);
        if (ReadCall(site) is not { Receiver: >= 0, Method: "let", Arguments: [] } || TrailingLambda(site) != lambda) return false;
        int callee = Named(site).FirstOrDefault(-1);
        return tree.Children(Child(callee, "navigation_suffix")).Any(n => Text(n) == "?.");
    }

    private static string? MutationCallEffect(string method)
    {
        bool Family(string verb) => method.Length > verb.Length && method.StartsWith(verb, StringComparison.Ordinal) &&
            char.IsAsciiLetterUpper(method[verb.Length]);
        if (method is "delete" or "remove" || Family("delete") || Family("remove") || Family("destroy")) return "delete";
        if (Family("grant") || Family("revoke") || Family("assign")) return "authorization-change";
        if (method is "save" or "persist" or "merge" or "flush" or "update" ||
            Family("add") || Family("create") || Family("insert") || Family("save") || Family("update") ||
            Family("replace") || Family("publish") || Family("archive") || Family("reset")) return "update";
        return null;
    }
}
