namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    internal const string FixedSqlTextProof = "fixed_javascript_sql_text";
    private const string SqlResearchProducer = "local_query_initializer";
    private HashSet<int>? fixedSqlHelpers;
    private SqlBindingHazards? sqlBindingHazards;
    private ILookup<int, (int Node, string? Method)>? pgMemberWrites;
    private sealed record SqlBindingHazards(HashSet<string> UncertainNames, bool DynamicScope, bool Module);

    private void FinalizeSqlEvidence()
    {
        var sites = observations.Where(pair => pair.Value is { Kind: "sink", Capability: "database_query", CweCandidates: ["CWE-89"] })
            .Select(pair => pair.Key).ToArray();
        foreach (var site in sites)
        {
            var item = observations[site];
            if (item.Captures is not {} captures || !operandsBySite[site].TryGetValue("query", out int query)) continue;
            NormalizePgQuery(site.Node, operandsBySite[site], captures, ref query);
            List<string> tags = [.. item.Tags];
            List<OperandFact> facts = [.. item.Context.OperandFacts ?? []];
            int budget = 384;
            if (FixedSqlText(query, 32, ref budget))
            {
                var capture = captures["query"];
                facts.Add(new("query", "query_structure", capture.Location, capture.Text, [FixedSqlTextProof]));
                tags.RemoveAll(tag => tag.StartsWith("dynamic-query-", StringComparison.Ordinal) ||
                    tag.StartsWith("dynamic-origin:", StringComparison.Ordinal) || tag.StartsWith("query-composition:", StringComparison.Ordinal) ||
                    tag is "review-origin:decision-critical" or "query-operand:nonliteral" or SdkQueryResearchTag);
                captures.Remove("dynamic_operand");
                captures.Remove("dynamic_operands");
                captures.Remove("query_composition");
            }
            else
            {
                if (!tags.Contains(SdkQueryResearchTag)) tags.Add(SdkQueryResearchTag);
                if (!tags.Contains("review-origin:decision-critical")) tags.Add("review-origin:decision-critical");
                if (!captures.ContainsKey("dynamic_operand"))
                {
                    captures["dynamic_operand"] = captures["query"];
                    tags.AddRange(["dynamic-query-operand", "query-operand:nonliteral", "dynamic-origin:unknown"]);
                }
                int owner = Scope(site.Node);
                if (owner > 0) facts.Add(new("resource_operation", "query_structure", Location(owner), "local_callable_context", ["query_api_and_execution"]));
                int producer = StableSqlValue(query);
                if (producer != RuntimeOperand(query))
                    facts.Add(new("query", "semantic_definition", Location(producer), SqlResearchProducer, ["query_producer_and_per_site_execution"]));
            }
            if (!tags.Contains("query-role:sql-text")) tags.Add("query-role:sql-text");
            var context = item.Context;
            if (captures.ContainsKey("query_config") && context.Literals != null)
            {
                context.Literals["query_config"] = context.Literals["query"];
                context.Literals["query"] = Literal(query);
                if (operandsBySite[site].TryGetValue("parameters", out int parameters)) context.Literals["parameters"] = Literal(parameters);
            }
            observations[site] = item with { Tags = [.. tags], Context = context with { OperandFacts = [.. facts] } };
        }
    }

    private void NormalizePgQuery(int call, Dictionary<string, int> operands, Dictionary<string, SourceMatch> captures, ref int query)
    {
        int config = RuntimeOperand(query);
        if (Kind(config) != "object" || !operands.TryGetValue("database", out int receiver) || Text(Field(Callee(call), "property")) != "query") return;
        int client = StableSqlValue(receiver);
        if (Kind(client) != "new_expression" || RuntimeModuleTarget(Callee(client)) is not ("pg.Pool" or "pg.Client") ||
            (pgMemberWrites ??= SdkMemberWrites())[client].Any(w => w.Method is null or "query")) return;
        int text = -1, values = -1;
        bool named = false;
        foreach (int prop in Children(config))
        {
            if (Kind(prop) != "pair") return;
            switch (Text(Field(prop, "key")).Trim('\'', '"'))
            {
                case "text" when text < 0: text = Field(prop, "value"); break;
                case "values" when values < 0: values = Field(prop, "value"); break;
                case "name" when !named: named = true; break;
                default: return;
            }
        }
        if (text < 0) return;
        captures["query_config"] = captures["query"];
        captures["query"] = Capture(text);
        captures.Remove("dynamic_operand");
        operands["query"] = query = text;
        if (values >= 0)
        {
            captures["parameters"] = Capture(values);
            operands["parameters"] = values;
        }
    }

    private bool FixedSqlText(int expression, int depth, ref int budget)
    {
        int n = RuntimeOperand(expression);
        if (n < 0 || tree[n].HasError || tree[n].Missing || depth == 0 || --budget < 0) return false;
        depth--;
        switch (Kind(n))
        {
            case "string" or "number" or "true" or "false" or "null": return true;
            case "binary_expression" when Text(Field(n, "operator")) == "+":
                return FixedSqlText(Field(n, "left"), depth, ref budget) && FixedSqlText(Field(n, "right"), depth, ref budget);
            case "ternary_expression":
                return FixedSqlText(Field(n, "consequence"), depth, ref budget) && FixedSqlText(Field(n, "alternative"), depth, ref budget);
            case "template_string":
                foreach (int part in Children(n).Where(i => Kind(i) == "template_substitution"))
                    if (!FixedSqlText(Children(part).FirstOrDefault(-1), depth, ref budget)) return false;
                return true;
            case "identifier":
                return FixedSqlText(SqlStableBinding(n) is { Value: >= 0 } local && local.Value < n ? local.Value : -1, depth, ref budget);
            case "call_expression" when Kind(Field(n, "arguments")) == "arguments" && !Children(Field(n, "arguments")).Any():
                int target = RuntimeOperand(Callee(n));
                if (SqlStableBinding(target) is not {} function) return false;
                return FixedSqlHelper(function.Value >= 0 && function.Value < target ? RuntimeOperand(function.Value) : function.Declaration, depth, ref budget);
            default: return false;
        }
    }

    private bool FixedSqlHelper(int function, int depth, ref int budget)
    {
        if (Kind(function) is not ("function_declaration" or "function_expression" or "arrow_function") ||
            Field(function, "parameter") >= 0 || Children(Field(function, "parameters")).Any() ||
            tree.Children(function).Any(n => Kind(n) == "async")) return false;
        if (fixedSqlHelpers?.Contains(function) == true) return true;
        int body = Field(function, "body");
        if (body < 0 || tree[body].HasError) return false;
        bool fixedReturn = false;
        if (Kind(body) != "statement_block") fixedReturn = FixedSqlText(body, depth, ref budget);
        else
            for (int n = body + 1; n < tree[body].Next; n++)
            {
                if (Function(Kind(n))) { n = tree[n].Next - 1; continue; }
                if (Kind(n) != "return_statement") continue;
                if (!FixedSqlText(Children(n).FirstOrDefault(-1), depth, ref budget)) return false;
                fixedReturn = true;
            }
        if (fixedReturn) (fixedSqlHelpers ??= []).Add(function);
        return fixedReturn;
    }

    private int StableSqlValue(int expression)
    {
        int n = RuntimeOperand(expression);
        for (int depth = 0; depth < 6 && SqlStableBinding(n) is { Value: >= 0 } local && local.Value < n; depth++) n = RuntimeOperand(local.Value);
        return n;
    }

    private Binding? SqlStableBinding(int use)
    {
        if (Kind(use) != "identifier" || tree.Ancestors(use).Any(i => Kind(i) == "with_statement")) return null;
        string name = Text(use);
        if (Lookup(name, use) is not {} binding || bindings[name].Count(b => b.Scope == binding.Scope) != 1 ||
            writes.TryGetValue(name, out var changes) && changes.Any(n => Lookup(name, n) == binding)) return null;
        var hazards = sqlBindingHazards ??= ReadSqlBindingHazards();
        if (hazards.DynamicScope || hazards.UncertainNames.Contains(name)) return null;
        if (Kind(binding.Declaration) == "function_declaration")
            return binding.Scope > 0 || hazards.Module ? binding : null;
        if (Kind(binding.Declaration) != "variable_declarator" || Kind(Field(binding.Declaration, "name")) != "identifier") return null;
        int declaration = tree[binding.Declaration].Parent;
        if (Kind(declaration) != "lexical_declaration") return null;
        int owner = tree.Ancestors(declaration).FirstOrDefault(n => Kind(n) is "statement_block" or "switch_body" or "for_statement" or "for_in_statement" or "class_static_block");
        if (!Contains(owner, use)) return null;
        bool constant = tree.Children(declaration).Any(i => Kind(i) == "const");
        return constant || binding.Scope > 0 || hazards.Module ? binding : null;
    }

    private SqlBindingHazards ReadSqlBindingHazards()
    {
        HashSet<string> names = new(StringComparer.Ordinal);
        bool dynamicScope = false;
        foreach (int n in Subtree(0))
        {
            string kind = Kind(n);
            if (kind is "identifier" or "shorthand_property_identifier_pattern")
                dynamicScope |= tree.Text(n).Contains((byte)'\\');
            else if (kind == "call_expression" && !dynamicScope)
            {
                int target = RuntimeOperand(Callee(n));
                dynamicScope = target >= 0 && tree.Text(target).SequenceEqual("eval"u8);
            }
            else if (kind is "class" or "enum_declaration" or "internal_module" or "abstract_class_declaration" or "import_alias")
            {
                // These runtime bindings are outside the document's lexical index.
                int name = kind == "import_alias" ? Children(n).FirstOrDefault(-1) : Field(n, "name");
                if (Kind(name) == "identifier" || Kind(name) == "type_identifier") names.Add(Text(name));
            }
            if (kind is not ("assignment_expression" or "augmented_assignment_expression" or "update_expression" or "for_in_statement")) continue;
            int raw = Field(n, kind == "update_expression" ? "argument" : "left");
            int left = RuntimeOperand(raw);
            if (raw != left && Kind(left) == "identifier") names.Add(Text(left));
            if (kind == "for_in_statement" || Kind(left) is "array_pattern" or "object_pattern" or "array" or "object")
                foreach (int target in Subtree(left))
                    if (Kind(target) is "identifier" or "shorthand_property_identifier_pattern") names.Add(Text(target));
        }
        return new(names, dynamicScope, Children(0).Any(n => Kind(n) is "import_statement" or "export_statement"));
    }
}
