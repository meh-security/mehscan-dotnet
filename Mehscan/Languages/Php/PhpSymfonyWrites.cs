namespace Mehscan;

internal sealed partial class PhpDocument
{
    private const string DoctrineManager = "doctrine\\orm\\entitymanagerinterface";
    private const string SymfonyController = "symfony\\bundle\\frameworkbundle\\controller\\abstractcontroller";
    internal const string SymfonyWriteResearch = "php-symfony-write-context";
    internal static readonly RuleDefinition SymfonyWrite = new("php-symfony-doctrine-write", "sensitive_operation",
        "authorization", "medium", 1, ["CWE-862", "CWE-639"],
        ["php", "symfony", "review-invariant:action-resource-authorization", SymfonyWriteResearch], []);

    private void CollectSymfonyWrite(int handler, List<RouteBinding> bindings)
    {
        if (!bindings.Any(binding => binding.Route.Method is "POST" or "PUT" or "PATCH" or "DELETE" or "ANY" &&
            binding.Facts.Any(fact => fact.Role == "route_registration" && fact.Value == "Symfony route attribute")) ||
            !callsByScope.TryGetValue(handler, out var sites)) return;

        foreach (int call in sites)
        {
            if (Kind(call) != "member_call_expression" || !FieldText(call, "name").Equals("flush", StringComparison.OrdinalIgnoreCase) ||
                Arguments(call) is not [] || BoundType(Field(call, "object"), call) != DoctrineManager ||
                project.IsClass(DoctrineManager) || !Valid(call)) continue;
            int producer = SymfonyWriteProducer(call, sites);
            if (producer < 0) continue;

            OperandFact[] facts =
            [
                .. bindings.SelectMany(binding => binding.Facts).Distinct().Take(24),
                new("mutation_producer", "semantic_definition", Locate(producer), "Doctrine entity operation or bound Symfony form",
                    ["affected_entity", "actor_authorization", "form_submission_and_validation"])
            ];
            Emit(SymfonyWrite.Id, call, new() { ["operation"] = call, ["producer"] = producer },
                DoctrineManager + "::flush", facts: facts, routeOwner: handler);
            return;
        }
    }

    private int SymfonyWriteProducer(int flush, List<int> sites)
    {
        string manager = FieldText(flush, "object");
        foreach (int candidate in sites)
        {
            if (candidate >= flush) break;
            if (Kind(candidate) != "member_call_expression" || !MandatoryBefore(candidate, flush) || !Valid(candidate)) continue;
            string name = FieldText(candidate, "name").ToLowerInvariant();
            if (name is "persist" or "remove" && FieldText(candidate, "object") == manager &&
                BoundType(Field(candidate, "object"), candidate) == DoctrineManager && Arguments(candidate) is [_]) return candidate;
            if (name == "handlerequest" && Arguments(candidate) is [var request] && RouteRequest(request, candidate, 6) &&
                IsBoundSymfonyForm(Field(candidate, "object"), candidate)) return candidate;
        }
        return -1;
    }

    private bool IsBoundSymfonyForm(int receiver, int at)
    {
        if (BoundType(receiver, at) == "symfony\\component\\form\\forminterface" &&
            !project.IsClass("symfony\\component\\form\\forminterface")) return true;
        int form = StableValue(receiver);
        if (Kind(form) != "member_call_expression" || FieldText(form, "object") != "$this" ||
            !FieldText(form, "name").Equals("createForm", StringComparison.OrdinalIgnoreCase) ||
            Arguments(form) is not { Length: >= 2 } values || Kind(values[1]) != "variable_name") return false;
        int type = classes[form];
        return type != 0 && DerivesFrom(ClassName(type), SymfonyController, 6) &&
            OwnedMethod(ClassName(type), "createForm", 6) == null;
    }
}
