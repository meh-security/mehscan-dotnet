namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private static readonly string[] OriginChecks = ["receiver_or_constructor_contract", "statement_ownership", "execution_and_access_policy"];
    private static readonly string[] CommandSlots = ["commandText", "parameters", "transaction", "commandTimeout", "commandType", "flags", "cancellationToken"];
    private OperandFact OriginFact(string role, int node, string value) =>
        new(role, "local_operand_origin", source.Locate(tree[node].Start, tree[node].End), value, OriginChecks);
    private OperandFact BoundaryFact(string role, int node, string reason) =>
        new(role, "operand_boundary", source.Locate(tree[node].Start, tree[node].End), reason, [reason]);

    private int DbLocalOrigin(int site, int operand, string name, string role, Dictionary<string, SourceMatch> captures, List<OperandFact> facts)
    {
        int scope = FlowScope(operand), binding = -1, block = -1;
        foreach (int n in ReceiverDeclarations(name))
        {
            if (tree[n].End >= tree[operand].Start || Kind(n) != "variable_declarator" || FlowScope(n) != scope) continue;
            int owner = tree.Ancestors(n).FirstOrDefault(i => Kind(i) is "block" or "using_statement" or "for_statement" or "foreach_statement", -1);
            if (owner < 0 || operand >= tree[owner].Next) continue;
            if (binding >= 0) { binding = -1; break; }
            binding = n; block = owner;
        }
        if (binding < 0) { facts.Add(BoundaryFact(role, operand, "unique_local_operand_binding")); return -1; }
        int value = Initializer(binding), id = tree.Field(binding, "name");
        if (value < 0 || id < 0 || tree[value].Start <= tree[id].End)
        { facts.Add(BoundaryFact(role, binding, "operand_initializer")); return -1; }
        facts.Add(OriginFact(role, value, name));
        int before = tree[role == "command" ? site : operand].Start;
        if (DatabaseIndex().Identifiers.TryGetValue(name, out var uses))
            foreach (int use in uses)
            {
                if (tree[use].Start < tree[binding].End || use >= tree[block].Next || tree[use].Start >= before && FlowScope(use) == scope) continue;
                facts.Add(BoundaryFact(role, use, "intervening_use_or_escape"));
                return -1;
            }
        if (tree[value].End - tree[value].Start > 2048) { facts.Add(BoundaryFact(role, value, "oversized_operand_initializer")); return -1; }
        captures[role + "_origin"] = Capture(value);
        return value;
    }

    private int DapperDefinition(int site, int query, Dictionary<string, SourceMatch> captures, List<OperandFact> facts)
    {
        int producer = Kind(query) == "identifier" ? DbLocalOrigin(site, query, Text(query), "query", captures, facts) : query;
        if (producer < 0) return -1;
        if (Kind(query) == "identifier" && SqlStableLocalInitializer(query) != producer)
        {
            facts.Add(BoundaryFact("query", query, "command_definition_lifetime"));
            return -1;
        }
        string? reason = null;
        if (Kind(producer) != "object_creation_expression") reason = "command_definition_constructor";
        else if (declaredTypes.Contains("CommandDefinition") || usings.Any(u => u.StartsWith("usingCommandDefinition=", StringComparison.Ordinal) ||
            u.StartsWith("globalusingCommandDefinition=", StringComparison.Ordinal)) || Text(tree.Field(producer, "type")) is not ("CommandDefinition" or "Dapper.CommandDefinition"))
            reason = "command_definition_identity";
        else if (tree[producer].End - tree[producer].Start > 2048) reason = "oversized_operand_initializer";
        if (reason != null) { facts.Add(BoundaryFact("query", producer, reason)); return -1; }
        var slots = new Dictionary<string, int>(StringComparer.Ordinal);
        int args = tree.Field(producer, "arguments"), index = 0;
        bool invalid = args < 0;
        foreach (int arg in Named(args).Where(n => Kind(n) != "comment"))
        {
            string slot = Name(arg);
            if (slot.Length == 0) slot = index < CommandSlots.Length ? CommandSlots[index] : "";
            int value = Named(arg).LastOrDefault(n => Kind(n) != "comment", -1);
            if (Kind(arg) != "argument" || !CommandSlots.Contains(slot) || tree.Children(arg).Any(n => Kind(n) is "ref" or "in" or "out") ||
                value < 0 || !slots.TryAdd(slot, value)) { invalid = true; break; }
            index++;
        }
        if (invalid) { facts.Add(BoundaryFact("query", producer, "command_definition_arguments")); return -1; }
        if (!slots.TryGetValue("commandText", out int sql)) { facts.Add(BoundaryFact("query", producer, "command_text_slot")); return -1; }
        captures["query_text"] = Capture(sql);
        if (slots.TryGetValue("parameters", out int parameters)) captures["query_values"] = Capture(parameters);
        if (slots.TryGetValue("commandType", out int mode)) captures["query_command_type"] = Capture(mode);
        bool fixedText = Kind(sql) is "string_literal" or "verbatim_string_literal" or "raw_string_literal";
        facts.Add(new("query", "query_structure", source.Locate(tree[sql].Start, tree[sql].End),
            fixedText ? slots.ContainsKey("parameters") ? "fixed_text_with_values" : "fixed_text" : "nonliteral_text",
            ["driver_and_overload_contract", "effective_command_type", "parameter_behavior", "data_access_policy"]));
        return sql;
    }
}
