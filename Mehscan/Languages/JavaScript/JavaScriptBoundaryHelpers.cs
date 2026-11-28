namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string ContinuationEngine = "ast-grep 0.45.1 + bounded-async-continuation-summary";
    private const string RxJsEngine = "ast-grep 0.45.1 + bounded-angular-rxjs-summary";
    private const string ParameterEngine = "ast-grep 0.45.1 + bounded-parameter-sink-summary";
    internal sealed record BoundaryHelper(string Module, string Export, string Method, SourceMatch Definition, string Role, int Slot, int Callback = -1, int Result = 0);

    internal IEnumerable<BoundaryHelper> BoundaryHelpers()
    {
        bool xmlProvider = calls.Any(i => Member(Callee(i)) == "xmlRegisterFsInputProviders");
        bool mongo = calls.Any(i => Text(Field(Callee(i), "property")) == "collection");
        for (int fn = 1; fn < tree.Count; fn++)
        {
            if (!Function(Kind(fn)) || !ValidSite(fn)) continue;
            string name = FunctionName(fn);
            string[] args = Parameters(fn).Select(Text).ToArray();
            if (args.Length == 0) continue;
            int parent = tree[fn].Parent;
            if (mongo && Kind(parent) == "assignment_expression" && Member(Field(parent, "left")).StartsWith("this.", StringComparison.Ordinal) &&
                Scope(fn) is int constructor && constructor > 0)
            {
                string method = Member(Field(parent, "left"))[5..];
                var definition = new SourceMatch(method, Location(fn));
                var ops = BodyNodes(fn).Where(i => Kind(i) == "call_expression" && Kind(Callee(i)) == "member_expression" &&
                    ValueBinding(Field(Callee(i), "object")) is {} collection && Text(Field(Callee(collection.Value), "property")) == "collection").ToArray();
                foreach (int op in ops)
                {
                    string api = Text(Field(Callee(op), "property"));
                    int first = Children(Field(op, "arguments")).FirstOrDefault(-1);
                    if (api is "find" or "findOne" or "update" or "remove" or "delete")
                    {
                        int predicate = PropertyValue(first, "$where");
                        for (int slot = 0; slot < args.Length; slot++)
                        {
                            string arg = args[slot];
                            if (predicate >= 0 && Subtree(predicate).Any(i => Kind(i) == "template_substitution" && Children(i).Any(k => Text(k) == arg)))
                                yield return new(ModuleKey(path), FunctionName(constructor), method, definition, "nosql_query", slot);
                            string normalized = arg.Replace("_", "").ToLowerInvariant();
                            if (normalized is ("userid" or "ownerid" or "accountid" or "tenantid" or "resourceid") &&
                                Subtree(fn).Any(i => Kind(i) == "call_expression" && Member(Callee(i)) == "parseInt" && Children(Field(i, "arguments")).Any(a => Text(a) == arg) ||
                                    Kind(i) == "pair" && Text(Field(i, "value")) == arg))
                                yield return new(ModuleKey(path), FunctionName(constructor), method, definition, "filter", slot);
                        }
                    }
                    if (api == "insert")
                    {
                        int arg = Array.IndexOf(args, "password");
                        if (arg >= 0 && Children(first).Any(i => Kind(i) == "shorthand_property_identifier" && Text(i) == "password" ||
                            Kind(i) == "pair" && Text(Field(i, "value")) == "password"))
                            yield return new(ModuleKey(path), FunctionName(constructor), method, definition, "password", arg);
                    }
                }
                continue;
            }
            if (name.Length == 0 || !tree.Ancestors(fn).Take(3).Any(i => Kind(i) == "export_statement")) continue;
            var def = new SourceMatch(name, Location(fn));
            string body = Compact(Text(fn));
            if (xmlProvider && body.Contains("XML_PARSE_NOENT") && body.Contains("XML_PARSE_DTDLOAD") && body.Contains("vm.runInContext("))
                for (int i = 0; i < args.Length; i++)
                    if (body.Contains("XmlDocument.fromString(" + args[i] + ",")) yield return new(ModuleKey(path), name, name, def, "xml", i);
            if (BodyNodes(fn).Any(i => Kind(i) is "if_statement" or "switch_statement" or "for_statement" or "for_in_statement" or "try_statement" or "while_statement")) continue;
            foreach (int c in BodyNodes(fn).Where(i => Kind(i) == "call_expression"))
            {
                int cb = Array.IndexOf(args, Member(Callee(c)));
                if (cb < 0) continue;
                var passes = Children(Field(c, "arguments")).ToArray();
                int result = passes.Length == 1 ? 0 : passes.Length == 2 && Kind(passes[0]) == "null" ? 1 : -1;
                if (result >= 0 && Array.IndexOf(args, Text(passes[result])) is int slot && slot >= 0 && slot != cb)
                    yield return new(ModuleKey(path), name, name, def, "callback", slot, cb, result);
            }
        }
    }

    internal void ApplyBoundaries(ILookup<(string, string), BoundaryHelper> helpers, JavaScriptImports imports, HashSet<string> modules)
    {
        foreach (int n in calls)
        {
            if (!ValidSite(n)) continue;
            int callee = Callee(n), receiver = Field(callee, "object");
            var args = Children(Field(n, "arguments")).ToArray();
            string observed = Member(callee);
            if (Text(Field(callee, "property")) == "then" && args.Length == 1 && Kind(receiver) == "call_expression" &&
                Resolve(Member(Callee(receiver)), receiver).Name == "Promise.resolve" && Children(Field(receiver, "arguments")).ToArray() is [int value])
                Continue(args[0], value, 0, new("Promise.resolve.then", Compact(Text(callee)), "alias", "high"));
            if (helpers.Count == 0) continue;
            bool instance = ValueBinding(receiver) is {} b && Kind(b.Value) == "new_expression";
            int binding = instance ? Callee(ValueBinding(receiver)!.Value.Value) : callee;
            string? target = Resolve(Member(binding), n).Name;
            if (target == null) continue;
            string? module = moduleNames.Where(m => target.StartsWith(m + ".", StringComparison.Ordinal)).MaxBy(m => m.Length);
            if (module == null) continue;
            string? key = imports.Candidates(path, module).Select(ModuleKey).SelectMany(m => new[] { m, m + "/index" }).FirstOrDefault(modules.Contains);
            if (key == null) continue;
            foreach (var h in helpers[(key, target[(module.Length + 1)..])].Distinct())
            {
                if ((uint)h.Slot >= args.Length || instance && Text(Field(callee, "property")) != h.Method) continue;
                var symbol = new ResolvedSymbol(h.Module + "." + h.Method, observed, "alias", "high");
                if (h.Role == "callback")
                {
                    if ((uint)h.Callback < args.Length) Continue(args[h.Callback], args[h.Slot], h.Result, symbol);
                }
                else if (h.Role == "xml")
                    Procedural(n, "xxe-parser-summary", "sink", "xml_parsing", new() { ["payload"] = args[h.Slot] }, ["CWE-611"],
                        ["xml", "external-entity", "libxml2-wasm", "parameter-to-parser", "maximum-depth-1"], "medium", "ast-grep 0.45.1 + bounded-libxml2-xxe-summary", symbol);
                else if (instance) Dao(n, args[h.Slot], h, symbol);
            }
        }

        void Continue(int callback, int origin, int result, ResolvedSymbol symbol)
        {
            if (!Function(Kind(callback)) || !observations.Any(p => p.Key.Node == origin && p.Value.Capability == "http_request_data")) return;
            var parameters = Parameters(callback);
            if (parameters.Length == 0 && Field(callback, "parameter") is int lone && lone >= 0) parameters = [lone];
            if ((uint)result >= parameters.Length || Kind(parameters[result]) != "identifier") return;
            string parameter = Text(parameters[result]);
            var uses = BodyNodes(callback).Where(i => Kind(i) == "identifier" && Text(i) == parameter && Lookup(parameter, i)?.Declaration == callback &&
                i != parameters[result] && observations.Any(p => p.Value.Kind == "sink" && Contains(p.Key.Node, i))).Take(5).ToArray();
            if (uses.Length > 4) return;
            foreach (int i in uses)
                Procedural(i, "async-continuation-request-source", "source", "http_request_data", new() { ["value"] = i, ["origin"] = origin }, [],
                    ["async-continuation", "callback-parameter-use", "maximum-depth-1", "maximum-uses-4", "callback-result-index:" + result], "medium", ContinuationEngine, symbol);
        }
    }

    private void Dao(int call, int arg, BoundaryHelper h, ResolvedSymbol symbol)
    {
        (string capability, string cwe, string tag) = h.Role switch
        {
            "filter" => ("resource_access", "CWE-639", "legacy-mongodb-resource-selector"),
            "password" => ("cryptographic_hash", "CWE-916", "legacy-mongodb-password-storage"),
            _ => ("database_query", "CWE-943", "legacy-mongodb-javascript-predicate")
        };
        string rule = Label + "-parameter-sink-summary";
        string cap = string.Concat(capability.Split('_').Select(k => char.ToUpperInvariant(k[0]) + k[1..]));
        string id = EvidenceId.For(path, $"{rule}-{cap}-{h.Role}-{h.Role}-parameter-{h.Slot}", tree[call].Start, tree[call].End);
        Dictionary<string, SourceMatch> captures = new() { [h.Role] = Capture(arg), ["helper_definition"] = h.Definition };
        List<string> tags = ["interprocedural", "parameter-to-sink", "maximum-depth-1", "helper-operand:" + h.Role, tag];
        if (h.Role == "nosql_query")
        {
            captures["dynamic_operand"] = Capture(arg);
            tags.AddRange(["dynamic-nosql-structure", "nosql-structure:unknown-document-structure", "review-origin:decision-critical", "review-language:" + Label]);
        }
        JavaScriptEvidence? sourceItem = null;
        if (h.Role == "password" || Kind(arg) == "identifier" && Lookup(Text(arg), arg) is {} b &&
            Kind(Field(b.Declaration, "name")) == "object_pattern" && Member(Field(b.Declaration, "value")) is ("req.query" or "req.params" or "req.body"))
        {
            bool password = h.Role == "password";
            string sourceRule = password ? "dao-password-material" : "dao-request-parameter";
            Dictionary<string, int> values = new() { ["name"] = arg };
            if (!password) values["origin"] = Field(Lookup(Text(arg), arg)!.Value.Declaration, "value");
            Procedural(arg, sourceRule, "source", password ? "credential_material" : "http_request_data", values, [],
                password ? ["credential", "password", "dao-parameter"] : ["http", "request", "dao-parameter", "maximum-depth-1"], "medium", ParameterEngine);
            sourceItem = observations[(Label + "-" + sourceRule, arg)];
        }
        observations[(id, call)] = new(id, rule, "sink", capability, Location(call), Enclosing(call), captures, [cwe], [.. tags], "medium",
            new("ast", ParameterEngine, 1), new(false, Reach(call), new("always"), null, runtime), symbol, sourceItem == null ? null : [sourceItem.Id]);
        operandsBySite[(id, call)] = new() { [h.Role] = arg };
        if (h.Role == "filter")
        {
            var item = observations[(id, call)];
            observations[(id, call)] = item with { Context = item.Context with { OperandFacts = [Boundary("filter", arg, "effective_selector_slot"),
                new("resource_operation", "query_structure", Location(Scope(call)), "local_callable_context", ["caller_authority", "branch_ordering", "operation_effects"])] } };
        }
    }

    private void CollectRxJs()
    {
        if (!moduleNames.Any(m => m.StartsWith("@angular/", StringComparison.Ordinal))) return;
        foreach (int call in calls)
        {
            int fn = Callee(call), service = Field(fn, "object");
            if (Text(Field(fn, "property")) != "subscribe" || Kind(service) != "call_expression" || !Member(Callee(service)).StartsWith("this.", StringComparison.Ordinal)) continue;
            int callback = Children(Field(call, "arguments")).FirstOrDefault(-1);
            if (Kind(callback) == "object") callback = PropertyValue(callback, "next");
            if (!Function(Kind(callback))) continue;
            int input = Parameters(callback).FirstOrDefault(Field(callback, "parameter"));
            if (Kind(input) != "identifier") continue;
            Add(callback, Text(input), false);
            foreach (int forward in BodyNodes(callback).Where(i => Kind(i) == "call_expression" && Member(Callee(i)).StartsWith("this.", StringComparison.Ordinal)))
            {
                var passed = Children(Field(forward, "arguments")).ToArray();
                int slot = Array.FindIndex(passed, a => Kind(a) == "identifier" && Text(a) == Text(input));
                if (slot < 0) continue;
                int owner = tree.Ancestors(forward).FirstOrDefault(i => Kind(i) == "class_body", -1);
                int method = Children(owner).FirstOrDefault(i => Kind(i) == "method_definition" && FunctionName(i) == Text(Field(Callee(forward), "property")), -1);
                if (method >= 0 && slot < Parameters(method).Length) Add(method, Text(Parameters(method)[slot]), true);
            }
            void Add(int owner, string parameter, bool helper)
            {
                var uses = observations.Where(p => p.Value.RuleId == Label + "-angular-html-trust-bypass" && Scope(p.Key.Node) == owner)
                    .SelectMany(p => operandsBySite[p.Key].Where(v => v.Key == "content").SelectMany(v => Subtree(v.Value))).Where(i => Kind(i) == "identifier" && Text(i) == parameter)
                    .Distinct().Take(5).ToArray();
                if (uses.Length > 4) return;
                foreach (int i in uses)
                {
                    const string rule = "angular-rxjs-stored-source";
                    Procedural(i, rule, "source", "stored_user_content", new() { ["value"] = i }, [], ["angular", "rxjs", "service-response",
                        helper ? "callback-parameter-local-helper-use" : "callback-parameter-use", helper ? "maximum-depth-2" : "maximum-depth-1",
                        "maximum-bindings-4", "maximum-uses-per-binding-4"], "medium", RxJsEngine, new("rxjs.Observable.subscribe.next", Compact(Text(fn)), "alias", "high"));
                    var key = (Label + "-" + rule, i);
                    observations[key] = observations[key] with { EnclosingSymbol = helper ? null : Enclosing(call) };
                }
            }
        }
    }
}
