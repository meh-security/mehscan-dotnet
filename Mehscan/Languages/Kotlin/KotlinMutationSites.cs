namespace Mehscan;

internal sealed partial class KotlinDocument
{
    internal sealed record MutationSite(int First, int Last, string Symbol, string Effect, string[] Handlers, OperandFact[] Facts);
    private sealed record MutationOperation(int Node, string Handler, string Effect, bool Assignment = false);

    internal IEnumerable<MutationSite> MutationSites(ReviewProject project)
    {
        if (Path.EndsWith(".gradle.kts", StringComparison.OrdinalIgnoreCase)) yield break;
        for (int node = 1; node < tree.Count; node++)
        {
            if (Kind(node) == "function_declaration" &&
                HasAnnotation(node, Spring, "PostMapping", "PutMapping", "PatchMapping", "DeleteMapping"))
            {
                int owner = tree.Ancestors(node).FirstOrDefault(IsClass, -1);
                if (IsSpringController(owner) &&
                    MutationAt(node, Child(node, "function_body"), DeclaredName(node), project, owner) is {} spring)
                    yield return spring;
            }
            else if (Kind(node) == "call_expression" && TrailingLambda(node) is >= 0 and var lambda &&
                KtorMutationRoute(node) is {} route && MutationAt(node, lambda, route, project) is {} ktor)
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

    private MutationSite? MutationAt(int anchor, int body, string symbol, ReviewProject project, int controller = -1)
    {
        if (body < 0 || symbol.Length == 0 || !BoundedReviewNode(anchor, 16384)) return null;
        var operations = MutationOperations(body, controller).ToArray();
        var facts = operations.Where(op => op.Assignment).Take(3).Select(op => MutationFact("kotlin_mutation_operation",
            Locate(op.Node), "Assignment to a property of the declared injected receiver")).ToList();
        string[] handlers = operations.Select(op => op.Handler).Distinct(StringComparer.Ordinal).Take(6).ToArray();
        string? effect = operations.Any(op => op.Effect == "delete") ? "delete" :
            operations.Any(op => op.Effect == "authorization-change") ? "authorization-change" : operations.FirstOrDefault()?.Effect;
        if (effect == null && controller >= 0)
            foreach (int site in MutationBody(body))
            {
                if (Kind(site) != "call_expression" || !Valid(site) || Reach(site).State == "unreachable" ||
                    project.MutationTarget(this, site) is not { Document: var target, Node: var method } ||
                    target == this && method == anchor || !target.BoundedReviewNode(method, 16384)) continue;
                int targetBody = target.Child(method, "function_body");
                if (targetBody < 0 || target.MutationOperations(targetBody, target.DirectMemberOwner(method)).FirstOrDefault() is not {} write) continue;
                effect = write.Effect;
                handlers = [target.DeclaredName(method), write.Handler];
                facts.Add(MutationFact("kotlin_mutation_call", Locate(site), "The route calls the unique member on the declared receiver"));
                facts.Add(MutationFact("kotlin_mutation_target", target.Locate(method), "Source declaration of the directly called member"));
                facts.Add(MutationFact("kotlin_mutation_operation", target.Locate(write.Node), "Write operation in the called member"));
                break;
            }
        return effect == null ? null : new(tree[anchor].Start, tree[anchor].End, symbol, effect, handlers, [.. facts]);
    }

    private static OperandFact MutationFact(string role, Location location, string value) => new(role, "query_structure", location, value,
        ["Confirm the effective execution and authorization in the deployed application."]);

    private IEnumerable<MutationOperation> MutationOperations(int body, int owner)
    {
        foreach (int node in MutationBody(body))
        {
            if (ReadCall(node) is { Receiver: >= 0 } call && MutationCallEffect(call.Method) is {} effect &&
                Valid(node) && Reach(node).State != "unreachable")
                yield return new(node, call.Method, effect);
            else if (owner >= 0 && Kind(node) == "assignment" && Valid(node) && Reach(node).State != "unreachable")
            {
                int target = Named(node).FirstOrDefault(-1);
                if (Lookup(Receiver(target)) is { Member: true, Mutable: false, Annotation: >= 0 } binding &&
                    Kind(binding.Declaration) == "class_parameter" && Contains(owner, binding.Declaration) &&
                    Member(target) is { Length: > 0 } property)
                    yield return new(node, property, "update", Assignment: true);
            }
        }
    }

    private IEnumerable<int> MutationBody(int body)
    {
        for (int node = body + 1; node < tree[body].Next; node++)
        {
            if (IsCallable(node))
            {
                if (!ImmediateMutationScope(node)) node = tree[node].Next - 1;
                continue;
            }
            yield return node;
        }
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
