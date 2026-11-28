namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string ResponseFieldEngine = "ast-grep 0.45.1 + dynamic-sensitive-response-field";
    private const string DuplicateEngine = "ast-grep 0.45.1 + duplicate-key-object-mutation";

    internal void CollectResponseFields(string[] sensitive)
    {
        if (sensitive.Length == 0) return;
        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) != "assignment_expression" || !ValidSite(n)) continue;
            int left = Field(n, "left"), right = Field(n, "right"), data = Field(right, "object");
            int index = RuntimeOperand(Field(left, "index")), selectedIndex = RuntimeOperand(Field(right, "index"));
            int record = Field(data, "object");
            if (Kind(left) != "subscript_expression" || Kind(right) != "subscript_expression" || Kind(index) != "identifier" || Text(index) != Text(selectedIndex) ||
                Text(Field(data, "property")) != "data" || Kind(record) != "identifier") continue;
            int loaderValue = ResponseRecordValue(record);
            if (Kind(loaderValue) != "call_expression") continue;
            string loader = Member(Callee(loaderValue));
            if (!loader.Contains("authenticatedUsers.") || loader.Split('.')[^1] is not ("from" or "get")) continue;
            int loop = tree.Ancestors(n).FirstOrDefault(i => Kind(i) == "for_in_statement" && Text(Field(i, "left")) == Text(index), -1);
            if (loop < 0 || ValueBinding(Field(loop, "right")) is not {} requested) continue;
            var pipeline = calls.Where(c => Contains(requested.Value, c)).ToArray();
            if (!pipeline.Any(c => Text(Field(Callee(c), "property")) == "map")) continue;
            int split = pipeline.FirstOrDefault(c => Text(Field(Callee(c), "property")) == "split", -1);
            if (split < 0 || ValueBinding(Field(Callee(split), "object")) is not {} selector) continue;
            int source = Subtree(selector.Value).FirstOrDefault(i => Kind(i) == "member_expression" &&
                Member(i, unwrapTypeSyntax: true) is "req.query.fields" or "request.query.fields", -1);
            if (source < 0 || !ValidSite(source)) continue;
            bool allowed = pipeline.Any(filter => Text(Field(Callee(filter), "property")) == "filter" &&
                calls.Where(c => Contains(Field(filter, "arguments"), c) && Text(Field(Callee(c), "property")) == "includes").Any(check =>
                    ValueBinding(Field(Callee(check), "object")) is {} b && Kind(b.Value) == "array" && Children(b.Value).Any() &&
                    Children(b.Value).All(i => QuotedRoute(i) is {} field && !sensitive.Contains(field, StringComparer.OrdinalIgnoreCase))));
            if (allowed) continue;
            string obj = Text(Field(left, "object"));
            int transfer = BodyNodes(Scope(n)).FirstOrDefault(i => i > n && Kind(i) == "assignment_expression" && Kind(Field(i, "left")) == "identifier" &&
                Kind(Field(i, "right")) == "object" && Subtree(Field(i, "right")).Any(k => Text(k) == obj), -1);
            if (transfer < 0) continue;
            string variable = Text(Field(transfer, "left"));
            int response = calls.FirstOrDefault(c => c > transfer && Scope(n) == Scope(c) && Member(Callee(c)) is ("res.json" or "res.jsonp") &&
                Children(Field(c, "arguments")).Any(i => Text(i) == variable), -1);
            if (response < 0) continue;
            Procedural(source, "express-query-field-selection", "source", "http_request_data", new() { ["name"] = source }, ["CWE-20"],
                ["http", "request", "attacker-controlled", "express", "response-field-selection"], "medium", ResponseFieldEngine);
            const string rule = "dynamic-sensitive-response-field";
            Procedural(right, rule, "sink", "resource_access", new() { ["field_selector"] = index, ["selected_value"] = right, ["response_assignment"] = transfer, ["response"] = response },
                ["CWE-200"], ["data-exposure", "dynamic-field", "sensitive-model-field", "express-response", "sensitive-fields:" + string.Join(',', sensitive)], "medium", ResponseFieldEngine);
            LinkContext(right, rule, observations[(Label + "-express-query-field-selection", source)], [
                new("alias", Location(right), null, "request-selected authenticated-user field"),
                new("assignment", Location(transfer), null, "selected field added to response object"),
                new("alias", Location(response), null, "response object reaches Express JSON output")], ["CWE-200"], "dynamic_response_field_exposure_is_syntactic", true);
        }
    }

    private int ResponseRecordValue(int record)
    {
        if (ValueBinding(record) is {} initialized) return RuntimeOperand(initialized.Value);
        string name = Text(record);
        if (Lookup(name, record) is not { Value: < 0 } binding || Kind(binding.Declaration) != "variable_declarator" ||
            !writes.TryGetValue(name, out var sites)) return -1;
        // A single conditional assignment gives possible provenance. The response path
        // remains syntactic because the assignment need not run on every branch.
        int assigned = -1;
        foreach (int write in sites)
        {
            if (write <= binding.Declaration || Lookup(name, write) != binding) continue;
            if (assigned >= 0 || Kind(write) != "assignment_expression" || Scope(write) != Scope(record) || write >= record)
                return -1;
            assigned = write;
        }
        return RuntimeOperand(Field(assigned, "right"));
    }

    private void CollectDuplicateKeys()
    {
        foreach (int n in calls)
        {
            int save = Callee(n);
            if (Text(Field(save, "property")) != "save" || Children(Field(n, "arguments")).Any() || !ValidSite(n) ||
                ValueBinding(Field(save, "object")) is not {} instance || Kind(instance.Value) != "call_expression") continue;
            int build = Callee(instance.Value), model = Field(build, "object");
            if (Text(Field(build, "property")) != "build" || Kind(model) != "identifier" || Children(Field(instance.Value, "arguments")).ToArray() is not [int argument] ||
                ValueBinding(argument) is not {} item || Kind(item.Value) != "object") continue;
            int branch = tree.Ancestors(n).FirstOrDefault(i => Kind(i) == "if_statement" && Contains(Field(i, "alternative"), n), -1);
            int condition = Field(branch, "condition"), reject = Field(branch, "consequence");
            if (branch < 0 || !Text(condition).Contains("!=") || !(Compact(Text(reject)).Contains("res.status(") || ExitReason(reject, 0) != null)) continue;
            foreach (int prop in Children(item.Value))
            {
                int persisted = Field(prop, "value");
                string array = Text(Field(persisted, "object")), key = Text(Field(prop, "key")).Trim('"', '\'');
                if (Kind(persisted) != "subscript_expression" || Compact(Text(Field(persisted, "index"))) != array + ".length-1") continue;
                int first = Subtree(condition).FirstOrDefault(i => Kind(i) == "subscript_expression" && Compact(Text(i)) == array + "[0]", -1);
                if (first < 0) continue;
                int push = calls.FirstOrDefault(c => c < branch && Scope(c) == Scope(n) && Member(Callee(c)) == array + ".push", -1);
                int selected = tree.Ancestors(push).FirstOrDefault(i => Kind(i) == "if_statement", -1);
                if (selected < 0 || !Contains(Field(selected, "consequence"), push)) continue;
                int keyNode = Subtree(Field(selected, "condition")).FirstOrDefault(i => QuotedRoute(i) == key, -1);
                int pushed = Children(Field(push, "arguments")).FirstOrDefault(-1), pair = Field(pushed, "object");
                if (keyNode < 0 || Text(Field(pushed, "property")) != "value" || Kind(pair) != "subscript_expression" ||
                    ValueBinding(Field(pair, "object")) is not {} parsed || Kind(parsed.Value) != "call_expression") continue;
                int raw = Children(Field(parsed.Value, "arguments")).FirstOrDefault(i => Member(i, unwrapTypeSyntax: true) == "req.rawBody", -1);
                if (raw < 0 || !ValidSite(raw)) continue;
                Procedural(raw, "express-raw-body", "source", "http_request_data", new() { ["name"] = raw }, ["CWE-20"],
                    ["http", "request", "attacker-controlled", "express", "raw-body"], "medium", DuplicateEngine);
                const string rule = "sequelize-duplicate-key-mutation";
                Procedural(n, rule, "sink", "resource_access", new() { ["duplicate_key"] = keyNode, ["filter"] = item.Value, ["model"] = model, ["persisted_value"] = persisted, ["validated_value"] = first },
                    ["CWE-639"], ["authorization", "object-mutation", "duplicate-key", "sequelize"], "medium", DuplicateEngine);
                var site = (Label + "-" + rule, n);
                var evidence = observations[site];
                observations[site] = evidence with { Context = evidence.Context with { OperandFacts = [Boundary("filter", item.Value, "effective_selector_slot"),
                    new("resource_operation", "query_structure", Location(Scope(n)), "local_callable_context", ["caller_authority", "branch_ordering", "operation_effects"])] } };
                LinkContext(n, rule, observations[(Label + "-express-raw-body", raw)], [
                    new("alias", Location(first), null, "first duplicate-key value used by ownership check"),
                    new("assignment", Location(persisted), null, "last duplicate-key value persisted")], ["CWE-639"], "duplicate_key_object_mutation_is_syntactic", true);
            }
        }
    }
}
