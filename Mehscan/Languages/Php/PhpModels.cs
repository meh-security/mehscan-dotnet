namespace Mehscan;

internal sealed partial class PhpDocument
{
    private const string EloquentModel = "illuminate\\database\\eloquent\\model";
    private const string EloquentBuilder = "illuminate\\database\\eloquent\\builder";
    internal const string QuerySelectorResearch = "php-structured-selector-context";
    internal const string ValidatedRequestInput = "php-validated-request-fields";
    internal static readonly RuleDefinition ModelSelector = new("php-laravel-model-selector", "sink", "resource_access",
        "medium", 1, ["CWE-639"], ["php", "laravel", "object-level-authorization", "review:source-flow-required"], []);
    internal static readonly RuleDefinition ModelFill = new("php-laravel-model-fill", "sink", "resource_access",
        "medium", 1, ["CWE-915"], ["php", "laravel", "mass-assignment", "review:source-flow-required"], []);

    private bool IsModel(string? candidate) => candidate != null && DerivesFrom(candidate, EloquentModel, 8);

    private void CollectModel(int call)
    {
        if (EffectiveRoutes(Scope(call)) == null || Kind(Field(call, "name")) != "name") return;
        string method = FieldText(call, "name").ToLowerInvariant();
        if (method is not ("find" or "findorfail" or "wherekey" or "where" or "wherein" or "fill" or "forcefill" or "update" or "create") ||
            Arguments(call) is not { Length: > 0 } args) return;
        bool isStatic = Kind(call) == "scoped_call_expression";
        int receiver = Field(call, isStatic ? "scope" : "object");
        string? type = isStatic ? Resolve(receiver, false, allowOwned: true) : BoundType(receiver, call);
        if (type != EloquentBuilder && !IsModel(type) || OwnedInvocation(type, call) != null) return;

        if (method is "fill" or "forcefill" or "update" or "create")
        {
            if (isStatic && method != "create" || !isStatic && method == "create" && type != EloquentBuilder ||
                args.Length > (method == "update" ? 2 : 1)) return;
            if (!HasOrigin(args[0])) return;
            OperandFact[] facts = [new("assigned_fields", "operand_boundary", Locate(args[0]), "eloquent_model_attributes",
                ["fillable_and_guarded_attributes", "validated_field_set", "field_authorization"])];
            int save = method is "update" or "create" ? call : FollowingSave(call, receiver);
            if (save >= 0) facts = [.. facts, Persistence(save)];
            var selection = save >= 0 && !isStatic && IsModel(type) ? ModelWriteOrigins(receiver, call) : [];
            if (selection.Count > 0)
                facts = [.. facts, new(ModelWriteImplementation, "semantic_definition", Locate(call), "selected_model_write", [])];
            if (Emit(ModelFill.Id, call, new() { ["assigned_fields"] = args[0], ["model"] = receiver }, type + "::" + method, facts: facts) is {} write)
                AddModelWritePaths(write, selection);
            return;
        }

        if (method is "where" or "wherein" && !HasModelConsumer(call)) return;
        int selector = ModelSelectorOperand(method, args);
        if (selector < 0 || !HasOrigin(selector)) return;
        Emit(ModelSelector.Id, call, new() { ["filter"] = selector, ["model"] = receiver }, type + "::" + method,
            tags: method is "where" or "wherein" or "wherekey" ? [QuerySelectorResearch] : null,
            facts: [new("filter", "operand_boundary", Locate(selector), "effective_selector_slot",
                ["query_execution", "actor_scope", "object_authorization"])]);
    }

    private int ModelSelectorOperand(string method, int[] args) => method switch
    {
        "find" or "findorfail" or "wherekey" when args.Length > 0 => args[0],
        "where" when args.Length is 2 or 3 && StringValue(args[0]) != null &&
            (args.Length == 2 || StringValue(args[1]) == "=") => args[^1],
        "wherein" when args.Length is 2 or 3 && StringValue(args[0]) != null => args[1],
        _ => -1
    };

    private bool HasOrigin(int operand)
    {
        int budget = 72;
        return Origins(operand, operand, 10, ref budget).Count != 0;
    }

    private bool HasModelConsumer(int call)
    {
        // The relation callback constrains an enclosing builder. Its outer query
        // must also be consumed before the filter becomes a review anchor.
        int owner = Scope(call);
        if (executedClosures.TryGetValue(owner, out int outer) && FieldText(outer, "name") is "whereHas" or "orWhereHas")
            return HasModelConsumer(outer);
        for (int node = Parent(call), hops = 0; hops < 16 && Kind(node) == "member_call_expression"; node = Parent(node), hops++)
            if (FieldText(node, "name").ToLowerInvariant() is "first" or "firstorfail" or "sole" or "find" or "findorfail" or "get" or "delete" or "update")
                return true;
        return false;
    }

    private OperandFact Persistence(int save) => new("model_persistence", "semantic_definition", Locate(save),
        "Eloquent persistence call", ["execution_path", "overrides_and_model_events", "authorization_policy"]);

    private int FollowingSave(int call, int receiver)
    {
        if (Kind(receiver) != "variable_name" || !callsByScope.TryGetValue(Scope(call), out var sites)) return -1;
        string model = Text(receiver);
        var (_, found) = LastWrite(receiver, call);
        if (found) return -1;
        int index = sites.BinarySearch(call);
        if (index < 0) return -1;
        for (int i = index + 1; i < sites.Count && i <= index + 96; i++)
        {
            int candidate = sites[i];
            if (IsSaveOf(candidate, model) && !LastWrite(receiver, candidate).Found) return candidate;
            if (Callback(candidate) is >= 0 and var callback && executedClosures.ContainsKey(callback) && CapturesValue(callback, model) &&
                !LastWrite(receiver, candidate).Found && callsByScope.TryGetValue(callback, out var operations))
                foreach (int nested in operations)
                    if (IsSaveOf(nested, model) && !LastWrite(receiver, nested).Found) return nested;
        }
        return -1;
    }

    private bool IsSaveOf(int call, string model) => Kind(call) == "member_call_expression" &&
        FieldText(call, "name").Equals("save", StringComparison.OrdinalIgnoreCase) &&
        Kind(Field(call, "object")) == "variable_name" && FieldText(call, "object") == model;
}
