namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private static readonly string[] FinancialFields = ["amount", "paidAmount", "price", "subtotal", "total", "totalAmount", "unitAmount"];
    private static readonly string[] SharedFields = ["balance", "credits", "remaining", "seats", "stock", "quota", "capacity", "available", "quantity", "usage"];
    private void CollectNextBusiness(int fn, JavaScriptRoute route)
    {
        int[] nodes = BodyNodes(fn).ToArray();
        var requests = new Dictionary<string, (int Node, string Field)>(StringComparer.Ordinal);
        var bodies = new HashSet<string>(StringComparer.Ordinal);
        foreach (int n in nodes.Where(i => Kind(i) == "variable_declarator"))
        {
            int name = Field(n, "name"), value = Unawait(Field(n, "value"));
            if (Kind(value) == "call_expression" && Text(Field(Callee(value), "property")) == "json" &&
                Parameters(fn).Any(p => Text(p) == Text(Field(Callee(value), "object"))))
            {
                if (Kind(name) == "identifier") bodies.Add(Text(name));
                else foreach (int prop in Children(name))
                {
                    int key = Kind(prop) == "pair_pattern" ? Field(prop, "key") : prop;
                    int bound = Kind(prop) == "pair_pattern" ? Field(prop, "value") : prop;
                    requests[Text(bound)] = (key, Text(key));
                }
            }
            else if (Kind(name) == "identifier" && Origin(value) is {} origin) requests[Text(name)] = origin;
        }
        if (requests.Count == 0 && bodies.Count == 0) return;
        var owned = observations.Where(p => p.Value is { Kind: "sink", Capability: "database_query", SymbolResolution.Confidence: "exact" or "high" } &&
            Contains(fn, p.Key.Node)).Select(p => p.Key.Node).Distinct().Order().ToArray();
        foreach (int n in owned)
        {
            string op = Member(Callee(n)).Split('.')[^1].ToLowerInvariant();
            if (op is not ("create" or "insert" or "insertrow" or "save" or "update" or "upsert" or "updaterow")) continue;
            var args = Children(Field(n, "arguments")).ToArray();
            int resource = args.FirstOrDefault(i => Kind(i) == "string", -1);
            string resourceName = QuotedRoute(resource)?.ToLowerInvariant() ?? "";
            foreach (int obj in args.Where(i => Kind(i) == "object"))
            {
                var fields = Children(obj).Select(i => Kind(i) == "pair" ? (Key: Field(i, "key"), Value: Field(i, "value")) : (Key: i, Value: i)).ToArray();
                foreach (var (key, value) in fields)
                {
                    string field = Text(key).Trim('"', '\'');
                    if (op != "updaterow" && FinancialFields.Contains(field, StringComparer.Ordinal))
                    {
                        var status = fields.FirstOrDefault(p => Text(p.Key) is "status" or "paymentStatus" && QuotedRoute(p.Value) is "paid" or "charged" or "succeeded" or "completed");
                        bool financial = Has(resourceName, "charge", "invoice", "order", "payment", "purchase", "transaction");
                        if (financial || status.Key != 0 || Has(Member(Callee(n)).ToLowerInvariant(), "payment", "purchase", "order", "invoice", "charge"))
                            Financial(n, key, value, financial ? resource : -1, status.Key == 0 ? -1 : status.Value);
                    }
                    if (field is "state" or "status" && Origin(value) is {} from &&
                        Has(resourceName, "account", "application", "approval", "invoice", "order", "payment", "request", "subscription", "ticket", "workflow"))
                        Transition(n, key, value, resource, from);
                    if (SharedFields.Contains(field) && Has(resourceName, "balance", "credit", "inventory", "quota", "reservation", "seat", "stock", "usage"))
                        SharedWrite(n, key, value, resource);
                }
            }
        }
        if (moduleNames.Contains("postgres"))
        {
            foreach (int n in nodes.Where(i => Kind(i) == "call_expression" && Kind(Field(i, "arguments")) == "template_string"))
            {
                int client = Callee(n);
                if (ValueBinding(client) is not {} b || Kind(b.Value) != "call_expression" || Resolve(Member(Callee(b.Value)), b.Value).Name != "postgres") continue;
                string query = Compact(Text(Field(n, "arguments"))).ToLowerInvariant();
                if (!query.Contains("update") || !query.Contains("where") || !query.Contains("set")) continue;
                foreach (var (delta, from) in requests)
                foreach (string field in SharedFields)
                {
                    string arg = "${" + delta.ToLowerInvariant() + "}";
                    if (!query.Contains(field + "=" + field + "-" + arg) || !query.Contains(field + ">=" + arg)) continue;
                    const string rule = "nextjs-atomic-shared-state-limit-control";
                    Emit(n, rule, "validation", new() { ["atomic_effect"] = n, ["state_field"] = n, ["requested_delta"] = from.Node, ["request_field"] = from.Node }, "CWE-362",
                        ["nextjs", "postgresql", "business-logic", "shared-state-limit", "single-conditional-update", "limit-predicate-same-statement"]);
                    Name(n, rule, "state_field", field); Name(n, rule, "requested_delta", delta); Name(n, rule, "request_field", from.Field);
                }
            }
        }

        (int Node, string Field)? Origin(int value)
        {
            if (Kind(value) is "identifier" or "shorthand_property_identifier" && requests.TryGetValue(Text(value), out var origin)) return origin;
            if (Kind(value) == "member_expression" && bodies.Contains(Text(Field(value, "object")))) return (value, Text(Field(value, "property")));
            return null;
        }
        int Unawait(int n) => Kind(n) == "await_expression" ? Children(n).FirstOrDefault(-1) : n;
        static bool Has(string value, params string[] terms) => terms.Any(value.Contains);
        string Terminal(int call) => Member(Callee(call)).Split('.')[^1];
        bool Authority(int call) => Has(Terminal(call).ToLowerInvariant(), "catalog", "order", "plan", "price", "pricing", "product", "quote");
        void Name(int n, string rule, string role, string name)
        {
            if (observations.TryGetValue((Label + "-" + rule, n), out var item) && item.Captures!.TryGetValue(role, out var cap))
                item.Captures[role] = cap with { Text = name };
        }
        void Emit(int n, string rule, string kind, Dictionary<string, int> caps, string cwe, string[] tags) =>
            Policy(n, rule, kind, "resource_access", caps, [cwe], tags, route);

        void Financial(int n, int key, int value, int resource, int status)
        {
            Dictionary<string, int> caps = new() { ["financial_effect"] = n, ["effect_field"] = key };
            if (resource >= 0) caps["financial_resource"] = resource;
            if (Origin(value) is {} from)
            {
                const string rule = "nextjs-client-controlled-financial-amount-review";
                caps["supplied_value"] = value; caps["request_field"] = from.Node;
                if (status >= 0) caps["financial_status"] = status;
                var helpers = nodes.Where(i => i < n && Kind(i) == "call_expression" && Authority(i)).DistinctBy(Terminal).ToArray();
                if (helpers.Length == 1) caps["authority_helper"] = helpers[0];
                Emit(n, rule, "sensitive_operation", caps, "CWE-840", ["nextjs", "business-logic", "financial-operation", "client-controlled-value",
                    "review-invariant:authoritative-value-binding", "recommendation:fix-application", helpers.Length == 1 ? "related-authority-helper-observed" : "authoritative-value-binding-not-observed"]);
                Name(n, rule, "request_field", from.Field);
                if (helpers.Length == 1) Name(n, rule, "authority_helper", Terminal(helpers[0]));
            }
            else if (Kind(value) == "member_expression" && ValueBinding(Field(value, "object")) is {} b &&
                Unawait(b.Value) is int loader && Kind(loader) == "call_expression" && Authority(loader))
            {
                const string rule = "nextjs-authoritative-financial-value-binding-control";
                caps["authority_helper"] = loader; caps["authoritative_value"] = value;
                Emit(n, rule, "validation", caps, "CWE-840", ["nextjs", "business-logic", "financial-operation", "authoritative-value-binding", "server-loaded-value"]);
                Name(n, rule, "authority_helper", Terminal(loader));
            }
        }

        void Transition(int n, int key, int value, int resource, (int Node, string Field) from)
        {
            Dictionary<string, int> caps = new() { ["next_state"] = value, ["state_resource"] = resource };
            int helper = -1;
            foreach (int branch in nodes.Where(i => i < n && Kind(i) == "if_statement" && ExitReason(Field(i, "consequence"), 0) != null))
            {
                int condition = Field(branch, "condition");
                if (!Compact(Text(condition)).TrimStart('(').StartsWith('!')) continue;
                foreach (int check in calls.Where(i => Contains(condition, i) && Children(Field(i, "arguments")).Any(a => Text(a) == Text(value))))
                {
                    int current = Enumerable.Range(check, tree[check].Next - check).FirstOrDefault(i => Kind(i) == "member_expression" && Text(Field(i, "property")) is ("state" or "status"), -1);
                    if (current < 0) continue;
                    if (Text(Field(Callee(check), "property")) == "includes" && Kind(Field(Callee(check), "object")) == "subscript_expression")
                    {
                        caps["current_state"] = current; caps["transition_control"] = branch;
                        Emit(branch, "nextjs-explicit-state-transition-control", "validation", caps, "CWE-841",
                            ["nextjs", "business-logic", "state-transition", "explicit-transition-map", "terminating-rejection"]); return;
                    }
                    if (!Has(Terminal(check).ToLowerInvariant(), "transition", "statemove", "workflow", "lifecycle")) continue;
                    helper = check; caps["transition_helper"] = check; caps["current_state"] = current;
                }
            }
            const string rule = "nextjs-client-controlled-state-transition-review";
            caps["transition_effect"] = n; caps["state_field"] = key; caps["request_field"] = from.Node;
            Emit(n, rule, "sensitive_operation", caps, "CWE-841", ["nextjs", "business-logic", "state-transition", "client-controlled-next-state",
                "review-invariant:state-transition-enforcement", "recommendation:review-then-fix-application", helper >= 0 ? "related-transition-helper-observed" : "transition-policy-not-observed"]);
            Name(n, rule, "request_field", from.Field);
            if (helper >= 0) Name(n, rule, "transition_helper", Terminal(helper));
        }

        void SharedWrite(int n, int key, int value, int resource)
        {
            if (ValueBinding(value) is not {} derived || Kind(derived.Value) != "binary_expression" || Text(Field(derived.Value, "operator")) != "-") return;
            int current = Field(derived.Value, "left"), delta = Field(derived.Value, "right");
            if (ValueBinding(current) is not {} observed || Origin(delta) is not {} from) return;
            int member = observed.Value, field = Field(member, Kind(member) == "subscript_expression" ? "index" : "property");
            if (Text(field).Trim('"', '\'') != Text(key)) return;
            int guard = nodes.FirstOrDefault(i => i < derived.Value && Kind(i) == "if_statement" && ExitReason(Field(i, "consequence"), 0) != null &&
                Compact(Text(Field(i, "condition"))) is var test && test.Contains(Text(current)) && test.Contains(Text(delta)) && (test.Contains('<') || test.Contains('>')), -1);
            if (guard < 0) return;
            int receiver = Field(member, "object");
            while (Kind(receiver) is "subscript_expression" or "member_expression") receiver = Field(receiver, "object");
            if (ValueBinding(receiver) is not {} b) return;
            int loader = Unawait(b.Value);
            if (Kind(loader) != "call_expression") return;
            const string rule = "nextjs-read-check-write-race-review";
            Emit(n, rule, "sensitive_operation", new() { ["current_value"] = member, ["derived_value"] = derived.Value, ["limit_check"] = guard,
                ["persistence_helper"] = n, ["request_field"] = from.Node, ["requested_delta"] = delta, ["shared_state_effect"] = n, ["state_field"] = key,
                ["state_load_helper"] = loader, ["state_resource"] = resource }, "CWE-362", ["nextjs", "business-logic", "shared-state-limit", "read-check-derive-write",
                "review-invariant:shared-state-limit-enforcement", "database-atomicity-unresolved", "recommendation:review-then-fix-application"]);
            Name(n, rule, "persistence_helper", Terminal(n)); Name(n, rule, "state_load_helper", Terminal(loader)); Name(n, rule, "request_field", from.Field);
        }
    }
}
