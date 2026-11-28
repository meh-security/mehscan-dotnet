namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string NodePolicyEngine = "ast-grep 0.45.1 + bounded-node-policy";
    private const string RequestPolicyEngine = "ast-grep 0.45.1 + bounded-node-request-boundary";

    private void CollectNodePolicy()
    {
        if (("/" + path).Contains("/data/static/codefixes/", StringComparison.OrdinalIgnoreCase)) return;
        foreach (int n in calls)
        {
            if (!ValidSite(n)) continue;
            int fn = Callee(n);
            string name = Member(fn);
            var args = Children(Field(n, "arguments")).ToArray();
            if (args.Length == 0) continue;
            if (name == "finale.resource" && args.Length == 1)
                Procedural(n, "generated-crud-review", "security_configuration", "authorization", new() { ["resource_configuration"] = args[0] },
                    ["CWE-862"], ["route-policy", "generated-crud", "needs-verification"], "medium", NodePolicyEngine);
            if (name is "app.get" or "app.use" && args.Length >= 2 && QuotedRoute(args[0]) is {} route &&
                !args.Skip(1).Any(v => Compact(Text(v)) is var t && (t.Contains("security.isAuthorized(") || t.Contains("security.isAdmin(") || t.Contains("security.isAccounting("))))
            {
                int index = args.Skip(1).FirstOrDefault(v => Kind(v) == "call_expression" && Member(Callee(v)) == "serveIndex", -1);
                bool directory = index >= 0 && name == "app.use";
                if (directory || name == "app.get" && route == "/metrics")
                {
                    Dictionary<string, int> captures = new() { ["route"] = args[0], ["registration"] = n };
                    int root = directory ? Children(Field(index, "arguments")).FirstOrDefault(-1) : -1;
                    if (Kind(root) == "string") captures["directory_root"] = root;
                    Procedural(n, directory ? "public-directory-index-review" : "public-metrics-route-review", "security_configuration", "http_request_handling",
                        captures, [directory ? "CWE-548" : "CWE-200"], ["route-policy", "public-exposure", "needs-verification", directory ? "directory-index" : "metrics"],
                        "medium", NodePolicyEngine);
                }
            }
            if (name == "app.post" && args.Length >= 2 && Function(Kind(args[1])) && QuotedRoute(args[0])?.ToLowerInvariant() is {} post &&
                (post.Contains("user") || post.Contains("register") || post.Contains("signup")))
            {
                string body = Compact(Text(args[1])).ToLowerInvariant();
                if (body.Contains("email.length!==0") && body.Contains("password.length!==0") && body.Contains("res.status(") && body.Contains(".send(") &&
                    body.Contains("next()") && !body.Contains("returnres.status(") && !body.Contains("elsereturnnext()") && !body.Contains("elsenext()"))
                {
                    const string rule = "registration-rejection-fallthrough-review";
                    Procedural(args[1], rule, "security_configuration", "http_request_handling", new() { ["handler"] = args[1], ["route"] = args[0] },
                        ["CWE-20"], ["registration", "required-fields", "rejection-response-falls-through", "recommendation:fix-application"], "high", RequestPolicyEngine);
                    observations[(Label + "-" + rule, args[1])].Captures!["route"] = new(post, Location(args[0]));
                }
            }
            if (name.EndsWith(".findOne", StringComparison.Ordinal) && name.Contains("securityanswer", StringComparison.OrdinalIgnoreCase) &&
                Scope(n) != 0 && calls.Any(c => Scope(c) == Scope(n) && Text(Field(Callee(c), "property")) == "update" &&
                    PropertyValue(Children(Field(c, "arguments")).FirstOrDefault(-1), "password") >= 0))
                Procedural(n, "knowledge-based-password-recovery-review", "security_configuration", "authentication", new() { ["answer_lookup"] = n },
                    ["CWE-640"], ["password-recovery", "knowledge-based-answer", "account-password-update", "recommendation:review-effective-policy"], "medium", RequestPolicyEngine);
            if (name == "tool" && args.Length == 1) Coupon(n, args[0]);
        }

        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) != "assignment_expression" || !ValidSite(n)) continue;
            int left = Field(n, "left"), value = Field(n, "right"), receiver = Field(left, "object");
            if (Text(Field(left, "property")) != "totpSecret" || Kind(receiver) != "identifier" || Text(value) != "secret" || Scope(n) == 0) continue;
            int save = calls.FirstOrDefault(c => c > n && Scope(c) == Scope(n) && Member(Callee(c)) == Text(receiver) + ".save", -1);
            if (save < 0) continue;
            Procedural(value, "totp-secret-source", "source", "credential_material", new() { ["secret"] = value },
                ["CWE-312"], ["authentication", "totp", "credential-material"], "medium", NodePolicyEngine);
            Procedural(n, "plaintext-totp-storage", "sink", "resource_access", new() { ["stored_value"] = value, ["field"] = left, ["persistence"] = save },
                ["CWE-312"], ["authentication", "totp", "model-field", "plaintext-storage", "sequelize-save"], "medium", NodePolicyEngine);
            Related(value, "totp-secret-source", n, "plaintext-totp-storage", "CWE-312",
                [new("assignment", Location(left), null, "TOTP secret assigned directly to persistent model field"),
                 new("alias", Location(save), null, "model saved without an observed encryption transform")]);
        }

        void Coupon(int tool, int config)
        {
            int execute = PropertyValue(config, "execute"), schema = PropertyValue(config, "inputSchema");
            if (!Function(Kind(execute)) || schema < 0 || !Compact(Text(schema)).Contains("discount:z.number().describe(")) return;
            int operation = calls.FirstOrDefault(c => Scope(c) == execute && Text(Field(Callee(c), "property")) == "generateCoupon" &&
                Children(Field(c, "arguments")).Select(Text).SequenceEqual(["discount"]), -1);
            if (operation < 0 || !ValidSite(operation)) return;
            int parameter = Enumerable.Range(execute, operation - execute).FirstOrDefault(i => Kind(i) == "shorthand_property_identifier_pattern" && Text(i) == "discount", -1);
            if (parameter < 0 || Enumerable.Range(execute, operation - execute).Any(i => Kind(i) == "if_statement" &&
                Compact(Text(Field(i, "condition"))) is var t && (t.Contains("discount>") || t.Contains("discount<")) && ExitReason(Field(i, "consequence"), 0) != null)) return;
            int input = Children(Field(operation, "arguments")).First();
            Dictionary<string, int> captures = new() { ["operation"] = input, ["tool_call"] = tool };
            List<PathStep> steps = [];
            if (Text(schema).Contains("maximum", StringComparison.OrdinalIgnoreCase))
            {
                captures["prose_limit"] = schema;
                steps.Add(new("ineffective_protection", Location(schema), null, "numeric limit exists in schema prose but not executable validation"));
            }
            steps.Add(new("alias", Location(input), null, "unbounded model tool argument reaches coupon generation"));
            Procedural(parameter, "model-tool-input", "source", "model_tool_input", new() { ["name"] = parameter },
                ["CWE-20"], ["ai", "llm", "tool-input", "model-controlled"], "medium", NodePolicyEngine);
            Procedural(operation, "unbounded-coupon-operation", "sink", "resource_access", captures,
                ["CWE-20"], ["ai", "llm", "privileged-tool", "prose-only-limit", "missing-executable-bound"], "medium", NodePolicyEngine);
            Related(parameter, "model-tool-input", operation, "unbounded-coupon-operation", "CWE-20", steps);
        }

        void Related(int input, string sourceRule, int n, string sinkRule, string cwe, List<PathStep> steps)
        {
            var source = observations[(Label + "-" + sourceRule, input)];
            var key = (Label + "-" + sinkRule, n);
            var sink = observations[key] with { RelatedEvidence = [source.Id] };
            observations[key] = sink;
            if (source.Context.Reachability.State == "reachable" && sink.Context.Reachability.State == "reachable")
                Paths.Add(MakePath(source, sink, steps, null, [cwe], false, "node_policy_relationship_is_syntactic"));
        }
    }
}
