namespace Mehscan;

internal sealed record JavaScriptHelper(string Module, string Export, string Name, SourceMatch Definition, int Slot,
    string Capability, string Role, string Cwe, string? ReturnedMember, bool Async, SourceMatch? Primitive = null);

internal sealed partial class JavaScriptDocument
{
    private readonly HashSet<string> moduleNames = new(StringComparer.Ordinal);
    internal static string ModuleKey(string path) => Repository.LanguageFor(path) is {} l && JavaScriptAnalysis.Supports(l)
        ? Path.ChangeExtension(path, null) : path;

    private int[] Parameters(int fn) => Children(Field(fn, "parameters")).Select(p =>
        Kind(p) is "required_parameter" or "optional_parameter" ? Field(p, "pattern") : p).ToArray();

    internal IEnumerable<JavaScriptHelper> Helpers()
    {
        var functionSinks = observations.Where(e => e.Value.Kind == "sink").ToLookup(e => Scope(e.Key.Node));
        for (int fn = 1; fn < tree.Count; fn++)
        {
            if (!Function(Kind(fn)) || Scope(fn) != 0 || !ValidSite(fn)) continue;
            int parent = tree[fn].Parent;
            string name = FunctionName(fn), export = "";
            if (tree.Ancestors(fn).Take(3).FirstOrDefault(i => Kind(i) == "export_statement", -1) is int wrapper && wrapper >= 0)
                export = tree.Children(wrapper).Any(n => Kind(n) == "default") ? "default" : name;
            else if (Kind(parent) == "assignment_expression" && Field(parent, "right") == fn)
            {
                string[] target = Member(Field(parent, "left")).Split('.');
                if (target is ["exports", _] or ["module", "exports", _]) name = export = target[^1];
                else if (target is ["module", "exports"]) export = "default";
            }
            if (name.Length == 0 || BodyNodes(fn).Any(n => Kind(n) is "if_statement" or "switch_statement" or "while_statement" or
                "for_statement" or "for_in_statement" or "do_statement" or "try_statement")) continue;
            if (HasUnsupportedSyntax) export = "";
            var parameters = Parameters(fn);
            string[] names = parameters.Select(p => Kind(p) == "identifier" ? Text(p) : "").ToArray();
            var definition = new SourceMatch(name, Location(fn));
            string module = ModuleKey(path);
            bool async = tree.Children(fn).Any(n => Kind(n) == "async");
            foreach (var sink in functionSinks[fn])
            {
                string? role = sink.Value.Capability switch
                {
                    "process_execution" => "command", "dynamic_code_execution" => "code",
                    "filesystem_read" or "filesystem_write" => "path", "outbound_network_request" => "endpoint",
                    "deserialization" => "payload", "html_output" => "content", "redirect" => "location", _ => null
                };
                if (sink.Value.SymbolResolution?.Canonical == "postgres.Sql.unsafe" && operandsBySite[sink.Key].TryGetValue("query", out int query))
                {
                    for (int node = query; node < tree[query].Next; node++)
                    {
                        if (Kind(node) != "identifier" || Lookup(Text(node), node)?.Declaration != fn) continue;
                        int position = Array.IndexOf(names, Text(node));
                        if (position >= 0 && !(writes.GetValueOrDefault(names[position])?.Any(w => Contains(fn, w)) ?? false))
                            yield return new(module, export, name, definition, position, "database_query", "query", "CWE-89", null, async);
                    }
                }
                if (role == null || !operandsBySite[sink.Key].TryGetValue(role, out int operand) || Kind(operand) != "identifier" ||
                    sink.Value.Context.Reachability.State != "reachable") continue;
                string parameter = Text(operand);
                int slot = Array.IndexOf(names, parameter);
                if (slot < 0 || Lookup(parameter, operand)?.Declaration != fn || writes.GetValueOrDefault(parameter)?.Any(i => Contains(fn, i)) == true) continue;
                yield return new(module, export, name, definition, slot, sink.Value.Capability, role, sink.Value.CweCandidates![0], null, async, sink.Value.Capability == "outbound_network_request" ? Capture(sink.Key.Node) : null);
            }
            int[] returns = BodyNodes(fn).Where(n => Kind(n) == "return_statement").ToArray();
            if (returns.Length != 1) continue;
            var result = Member(Children(returns[0]).FirstOrDefault(-1)).Split('.');
            if (result.Length < 3 || result[1] is not ("body" or "params" or "headers" or "query" or "cookies")) continue;
            int index = Array.IndexOf(names, result[0]);
            if (index >= 0 && writes.GetValueOrDefault(result[0])?.Any(i => Contains(fn, i)) != true)
                yield return new(module, export, name, definition, index, "http_request_data", "value", "", string.Join('.', result.Skip(1)), async);
        }
    }

    internal void ApplyHelpers(ILookup<(string Module, string Name), JavaScriptHelper> exported,
        ILookup<(string Module, string Name), JavaScriptHelper> local, HashSet<string> uniqueModules, JavaScriptImports imports, JavaScriptModuleGraph graph)
    {
        foreach (int call in calls)
        {
            string observed = Member(Callee(call));
            if (observed.Length == 0 || !ValidSite(call)) continue;
            string head = observed.Split('.')[0];
            var binding = Lookup(head, call);
            if (binding == null || writes.TryGetValue(head, out var sites) && sites.Any(i => Lookup(head, i) == binding)) continue;
            IEnumerable<JavaScriptHelper> summaries;
            if (binding.Value.Target == null)
            {
                if (observed != head || binding.Value.Scope != 0) continue;
                summaries = local[(ModuleKey(path), head)].Where(h => h.Definition.Location.Path == path);
            }
            else
            {
                string target = Resolve(observed, call).Name ?? "";
                string? module = moduleNames.Where(m => target == m || target.StartsWith(m + ".", StringComparison.Ordinal)).MaxBy(m => m.Length);
                if (module == null) continue;
                string name = target == module ? "default" : target[(module.Length + 1)..];
                bool commonJs = Kind(binding.Value.Declaration) != "import_statement";
                string? key = imports.Candidates(path, module, commonJs).Select(ModuleKey)
                    .SelectMany(k => new[] { k, k + "/index" }).FirstOrDefault(uniqueModules.Contains);
                if (graph.Resolve(path, module, name, commonJs) is {} resolved && exported.Contains(resolved)) summaries = exported[resolved];
                else if (key != null) summaries = exported[(key, name)];
                else continue;
            }
            var definitions = summaries.Distinct().ToArray();
            if (definitions.Length == 0 || definitions.Any(h => h.Definition != definitions[0].Definition)) continue;
            int[] args = Children(Field(call, "arguments")).ToArray();
            foreach (var h in definitions)
            {
                if (h.Slot >= args.Length) continue;
                int arg = args[h.Slot];
                var symbol = new ResolvedSymbol(h.Module + "." + h.Name, observed, "alias", "high");
                if (h.ReturnedMember != null)
                {
                    string root = Member(arg).Split('.')[0];
                    int owner = Scope(call);
                    if (Kind(tree[call].Parent) == "return_statement" || h.Async && Kind(tree[call].Parent) != "await_expression" ||
                        owner == 0 || root.Length == 0 || !Parameters(owner).Any(p => Text(p) == root) ||
                        root is not ("req" or "request" or "ctx" or "context") && !Text(Field(owner, "parameters")).Contains("Request")) continue;
                    Procedural(call, "parameter-return-request-source", "source", h.Capability, new() { ["value"] = call }, [],
                        ["interprocedural", "parameter-to-return", "maximum-depth-1"], "medium", "ast-grep 0.45.1 + bounded-parameter-return-summary", symbol);
                    continue;
                }
                string id = Label + "-parameter-sink-summary";
                string canonicalCapability = string.Concat(h.Capability.Split('_').Select(w => char.ToUpperInvariant(w[0]) + w[1..]));
                string evidenceId = EvidenceId.For(path, $"{id}-{canonicalCapability}-{h.Role}-{h.Role}-parameter-{h.Slot}", tree[call].Start, tree[call].End);
                var keySite = (evidenceId, call);
                List<string> tags = ["interprocedural", "parameter-to-sink", "maximum-depth-1", "helper-operand:" + h.Role, h.Capability == "database_query" ? "postgres-js-unsafe-query" : "bounded-helper"];
                if (h.Capability is "process_execution" or "filesystem_read" or "filesystem_write" or "outbound_network_request")
                    tags.Add("review-admission:source-sink-required");
                if (h.Primitive != null) tags.AddRange(["http", "network", "ssrf", "http-effect:observed-direct-parameter", "http-effect:reachability-and-controls-unproved"]);
                if (h.Capability == "process_execution") tags.Add("process-invocation:executable-selection");
                if (h.Capability == "deserialization") tags.AddRange(["loader-capability:structured-data", "deserialization-input:bytes-or-text"]);
                if (h.Capability is "process_execution" or "dynamic_code_execution" or "redirect" or "outbound_network_request" && Literal(arg).State != "known")
                    tags.AddRange(["review-origin:decision-critical", "review-language:" + Label]);
                observations[keySite] = new(evidenceId, id, "sink", h.Capability, Location(call), Enclosing(call),
                    new() { [h.Role] = Capture(arg), ["helper_definition"] = h.Definition }, [h.Cwe], [.. tags], "medium",
                    new("ast", "ast-grep 0.45.1 + bounded-parameter-sink-summary", 1), new(false, Reach(call), new("always"), null, runtime), symbol);
                operandsBySite[keySite] = new() { [h.Role] = arg };
                if (h.Primitive != null)
                {
                    var evidence = observations[keySite];
                    evidence.Captures!["http_helper_definition"] = h.Definition;
                    evidence.Captures["http_primitive_0_definition"] = h.Primitive;
                    if (Scope(call) is int owner && owner > 0)
                        observations[keySite] = evidence with { Context = evidence.Context with { OperandFacts = [new("outbound_operation", "query_structure", Location(owner), "local_callable_context", ["caller_authority", "branch_ordering", "operation_effects"])] } };
                }
                if (h.Capability == "database_query")
                    QueryComposition(keySite, arg, tags);
            }
        }
    }
}
