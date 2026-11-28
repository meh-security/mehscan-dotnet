using System.Globalization;
using System.Text;

namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private readonly Dictionary<(string Rule, int Node), Dictionary<string, int>> operandsBySite = [];

    private void CollectPaths()
    {
        var inputs = observations.Where(p => p.Value.Kind == "source" && p.Value.Provenance.Engine is not (FileRoleEngine or DuplicateEngine or ResponseFieldEngine) && p.Value.Context.Reachability.State == "reachable")
            .ToLookup(p => p.Key.Node, p => p.Value);
        if (inputs.Count == 0) return;
        var bound = observations.Where(p => BoundSource(p.Value))
            .ToLookup(p => (Scope(p.Key.Node), Text(p.Key.Node)), p => p.Value);
        var byNode = observations.ToLookup(p => p.Key.Node);
        var byId = observations.Values.DistinctBy(e => e.Id).ToDictionary(e => e.Id);
        var found = new HashSet<string>(StringComparer.Ordinal);
        bool hasNodePath = moduleNames.Contains("path") || moduleNames.Contains("path/posix") || moduleNames.Contains("path/win32");
        foreach (var (site, sink) in observations)
        {
            if (sink.Provenance.Engine is PasswordEngine or IdentityEngine or NodePolicyEngine or FileRoleEngine or ResponseFieldEngine or DuplicateEngine or PugEngine || sink.Provenance.Engine == ObjectInputEngine && !sink.RuleId.EndsWith("-nextjs-whole-body-persistence", StringComparison.Ordinal) || sink.Kind != "sink" || sink.Context.Reachability.State != "reachable") continue;
            if (sink.Context.ResourcePolicy?.State is "owner_scoped" or "public_catalog") continue;
            if (sink.Capability == "outbound_network_request" && runtime == "browser") continue;
            foreach (var relation in RuleCatalog.Relations.Value[sink.Capability])
            foreach (string role in relation.Inputs)
            {
                if (!operandsBySite[site].TryGetValue(role, out int operand)) continue;
                // Knex binding slots cannot constrain the SQL text operand.
                bool knexQuery = role == "query" && sink.Provenance.Engine == KnexEngine;
                var sqlBinding = role == "query" && !knexQuery ? byNode[site.Node].FirstOrDefault(p => p.Value.Capability == "sql_parameterization" &&
                    operandsBySite[p.Key].GetValueOrDefault("query", -1) == operand).Value : null;
                var origins = Origins(operand, operand, 0, sink, role);
                bool mongoFilter = sink.Provenance.Engine == MongoFindEngine && role == "nosql_query" &&
                    mongoFilterOperands?.ContainsKey(site.Node) == true;
                if (mongoFilter)
                    origins = mongoFilterOperands![site.Node].SelectMany(value => Origins(value, value, 0, sink, role)
                        .Select(origin => (origin.Input, new List<PathStep>(origin.Steps) { new("alias", Location(value), null, "MongoDB filter operand") })));
                if (sqlBinding != null && operandsBySite[(sqlBinding.RuleId, site.Node)].TryGetValue("parameters", out int parameters))
                {
                    // Binding arrays convey data through a parameter slot; selector objects have separate semantics.
                    if (Kind(parameters) == "array")
                        origins = origins.Concat(Children(parameters).SelectMany(value => inputs[value]).Select(src => (src, new List<PathStep>())));
                    else if (Kind(parameters) == "object")
                        foreach (int property in Children(parameters).Where(i => Kind(i) == "pair"))
                        {
                            int value = Field(property, "value");
                            origins = origins.Concat(inputs[value].Select(src => (src, new List<PathStep>())));
                        }
                }
                bool traceFilePath = hasNodePath && role == "path" && sink.Capability is ("filesystem_read" or "filesystem_write");
                var ordinarySources = traceFilePath ? new HashSet<string>(StringComparer.Ordinal) : null;
                var candidates = origins.Select(origin =>
                {
                    ordinarySources?.Add(origin.Input.Id);
                    return (origin.Input, origin.Steps, NodePath: false);
                });
                if (traceFilePath)
                    candidates = candidates.Concat(NodeFileOrigins(operand, inputs)
                        .Where(origin => !ordinarySources!.Contains(origin.Input.Id))
                        .Select(origin => (origin.Input, origin.Steps, NodePath: true)));
                foreach (var (input, aliases, nodePath) in candidates)
                {
                    if (!relation.Sources.Contains(input.Capability)) continue;
                    if (sink.RuleId.EndsWith("-nextjs-whole-body-persistence", StringComparison.Ordinal) && sink.RelatedEvidence?.Contains(input.Id) != true) continue;
                    var control = knexQuery ? null : sqlBinding ?? byNode[site.Node].FirstOrDefault(p => p.Value.Capability == relation.Protection && (p.Value.Capability != "process_argument_separation" || role == "arguments") &&
                        operandsBySite[p.Key].TryGetValue(role, out int controlled) && controlled == operand).Value;
                    if (control == null && input.Tags.Contains("postmessage") && relation.Protection == "authorization")
                        control = observations.FirstOrDefault(p => p.Value.RuleId.EndsWith("-browser-message-origin-validation", StringComparison.Ordinal) &&
                            p.Key.Node < site.Node && Scope(p.Key.Node) == Scope(site.Node) &&
                            p.Value.Captures?.GetValueOrDefault("value")?.Text == input.Captures?.GetValueOrDefault("value")?.Text).Value;
                    if (aliases.FirstOrDefault(s => s.Kind == "protection") is {} transformed)
                    {
                        var validation = byId[transformed.EvidenceId!];
                        if (validation.Capability != relation.Protection) continue;
                        control = validation;
                        aliases.RemoveAll(s => s.Kind == "protection");
                    }
                    bool guarded = tree.Ancestors(site.Node).TakeWhile(parent => !Function(Kind(parent))).Any(parent =>
                        Kind(parent) is "if_statement" or "switch_statement" or "ternary_expression" or "for_statement" or "while_statement" or "try_statement" or "catch_clause");
                    if (sink.RuleId.EndsWith("-nextjs-response-redirect", StringComparison.Ordinal) && aliases.Count == 0) guarded = false;
                    JavaScriptEvidence? boundValues = null;
                    if (control != null && sink.RuleId.EndsWith("-mysql-query", StringComparison.Ordinal) && operandsBySite[site].TryGetValue("parameters", out int values))
                        boundValues = byNode[values].FirstOrDefault(p => p.Value.Capability == "sql_parameterization").Value;
                    bool closure = sink.RuleId.EndsWith("-mysql-query", StringComparison.Ordinal) && Kind(operand) == "identifier" && ValueBinding(operand) is {} sourceBinding &&
                        Scope(operand) != Scope(sourceBinding.Declaration);
                    string? uncertainty = nodePath ? "node_path_transform_is_syntactic" : mongoFilter ? "mongodb_filter_operand_is_syntactic" :
                        closure ? "node_lexical_closure_capture_is_syntactic" :
                        input.Tags.Contains(RxJsJoinTag) ? "angular_rxjs_fork_join_slot_is_syntactic" :
                        input.Tags.Contains(RxJsLoopTag) ? "angular_rxjs_loop_alias_is_syntactic" :
                        input.Tags.Contains(ModelAssignmentTag) ? "stored_model_assignment_is_syntactic" : null;
                    var path = MakePath(input, sink, aliases, control, relation.Cwes, guarded, uncertainty, boundValues,
                        nodePath ? NodePathDepth : 4);
                    if (found.Add(path.Id)) Paths.Add(path);
                }
            }
        }

        IEnumerable<(JavaScriptEvidence Input, List<PathStep> Steps)> Origins(int n, int original, int depth, JavaScriptEvidence sink, string role)
        {
            if (n < 0 || depth > 4) yield break;
            foreach (var input in inputs[n]) yield return (input, []);
            if (Kind(n) == "identifier" && Lookup(Text(n), n) is { Value: >= 0 } reassigned && writes.TryGetValue(Text(n), out var mutations))
            {
                var changes = mutations.Where(w => w > reassigned.Declaration && w < n && Lookup(Text(n), w) == reassigned).ToArray();
                if (changes is [int update] && Scope(update) == Scope(n))
                {
                    string name = Text(n);
                    int right = RuntimeOperand(Field(update, "right"));
                    string? via = Kind(right) == "call_expression" && Member(Callee(right)) == name + ".trim" && !Children(Field(right, "arguments")).Any() ? name + ".trim" : null;
                    if (IsBoundedStringChoice(right, name)) via = name + ".bounded length/truncation choice";
                    if (via != null)
                    {
                        int value = RuntimeOperand(reassigned.Value);
                        int[] parts = Kind(value) == "ternary_expression" ? [Field(value, "consequence"), Field(value, "alternative")] : [value];
                        foreach (int part in parts)
                        foreach (var (input, steps) in Origins(part, original, depth + 1, sink, role))
                            yield return (input, [.. steps, new("assignment", Location(reassigned.Declaration), null, name), new("alias", Location(update), null, name + " via " + via)]);
                    }
                }
            }
            if (Kind(n) == "identifier" && Lookup(Text(n), n) is {} parameter && Function(Kind(parameter.Declaration)) &&
                !writes.GetValueOrDefault(Text(n), []).Any(w => w < n && Lookup(Text(n), w) == parameter))
                foreach (var input in bound[(parameter.Declaration, Text(n))])
                    yield return (input, [new("alias", Location(original), null, "NestJS-bound parameter " + Text(n))]);
            if (Kind(n) is ("identifier" or "shorthand_property_identifier") && ValueBinding(n) is {} binding && (Scope(n) == Scope(binding.Declaration) || sink.RuleId.EndsWith("-mysql-query", StringComparison.Ordinal) && tree.Ancestors(n).Contains(Scope(binding.Declaration))))
            {
                foreach (var (input, steps) in Origins(binding.Value, original, depth + 1, sink, role))
                {
                    if (steps.Any(step => step.Kind == "protection")) yield return (input, steps);
                    else if (BoundSource(input))
                        yield return (input, [new("alias", Location(binding.Declaration), null, Text(n)), .. steps]);
                    else
                    {
                        string name = Text(n);
                        if (steps.Count > 0 && Kind(binding.Value) == "binary_expression") name += " via value.JavaScript string composition";
                        if (input.Capability == "stored_user_content" && Kind(binding.Value) == "call_expression" && Text(Field(Callee(binding.Value), "property")) is ("slice" or "substring" or "substr"))
                            name += " via " + Member(Callee(binding.Value));
                        yield return (input, [.. steps, new(steps.Count == 0 ? "assignment" : "alias", Location(binding.Declaration), null, name)]);
                    }
                }
            }
            else if (Kind(n) == "object" && depth == 0)
            {
                foreach (int value in Children(n).Where(c => Kind(c) is "pair" or "shorthand_property_identifier")
                    .Select(c => Kind(c) == "pair" ? Field(c, "value") : c))
                    foreach (var origin in Origins(value, original, depth + 1, sink, role))
                        if (origin.Input.Capability == "credential_material" || role == "endpoint" && sink.SymbolResolution?.Canonical == "html-pdf-node.generatePdf" || role == "filter" && sink.Capability == "resource_access" ||
                            role == "query" && sink.RuleId.EndsWith("-parameter-sink-summary", StringComparison.Ordinal) && origin.Input.Tags.Contains("nextjs-app-router")) yield return origin;
            }
            else if (Kind(n) is "call_expression" or "new_expression")
            {
                int receiver = Field(Callee(n), "object");
                if (role == "query" && sink.RuleId.EndsWith("-parameter-sink-summary", StringComparison.Ordinal) && Kind(tree[n].Parent) == "await_expression")
                    foreach (int a in Children(Field(n, "arguments")))
                        foreach (var src in inputs[a].Where(e => e.Tags.Contains("nextjs-app-router"))) yield return (src, []);
                if (role == "location" && Text(Field(Callee(n), "property")) == "toString")
                    foreach (var origin in Origins(receiver, original, depth + 1, sink, role)) yield return origin;
                string target = Resolve(Member(Callee(n)), n).Name ?? "";
                if (role == "path" && target is ("path.join" or "path.resolve") || role == "location" && target == "URL")
                    foreach (int arg in Children(Field(n, "arguments")))
                        foreach (var origin in Origins(arg, original, depth + 1, sink, role))
                            if (origin.Input.Capability == "uploaded_file_path" || target == "URL" && origin.Input.Tags.Contains("nextjs-app-router")) yield return origin;
                if (role == "query" && sink.Provenance.Engine != KnexEngine && Kind(tree[n].Parent) == "template_substitution" &&
                    !byNode[n].Any(p => p.Value.Capability == "fixed_format_transform") &&
                    !moduleNames.Any(m => m.StartsWith('.') && target.StartsWith(m + ".", StringComparison.Ordinal)))
                    foreach (int arg in Children(Field(n, "arguments")))
                        foreach (var origin in Origins(arg, original, depth + 1, sink, role)) yield return origin;
                if (sink.RuleId.EndsWith("-xxe-parser-summary", StringComparison.Ordinal) && Text(Field(Callee(n), "property")) == "toString")
                    foreach (var input in inputs[Callee(n)]) yield return (input, []);
                if (sink.RuleId.EndsWith("-xxe-parser-summary", StringComparison.Ordinal) && Text(Field(Callee(n), "property")) == "toString")
                    foreach (var origin in Origins(receiver, original, depth + 1, sink, role)) yield return origin;
                if (Text(Field(Callee(n), "property")) is "slice" or "substring" or "substr")
                    foreach (var origin in Origins(receiver, original, depth + 1, sink, role))
                        if (origin.Input.Capability == "stored_user_content") yield return origin;
                if (Text(Field(Callee(n), "property")) == "get" && Kind(receiver) == "new_expression" &&
                    Resolve(Member(Callee(receiver)), receiver).Name == "URLSearchParams")
                {
                    int value = Children(Field(receiver, "arguments")).FirstOrDefault(-1);
                    foreach (var origin in Origins(value, original, depth + 1, sink, role))
                        if (origin.Input.Capability == "browser_input") yield return origin;
                }
                foreach (var pass in byNode[n].Where(p => p.Value.Capability is "url_parsing" or "path_canonicalization" or "html_encoding"))
                {
                    if (!operandsBySite[pass.Key].TryGetValue("value", out int value)) continue;
                    foreach (var (input, steps) in Origins(value, original, depth + 1, sink, role))
                        yield return pass.Value.Capability == "html_encoding"
                            ? (input, [.. steps, new("protection", pass.Value.Location, pass.Value.Id)]) : (input, steps);
                }
            }
            else if (Kind(n) is "member_expression" or "subscript_expression")
            {
                foreach (var input in Subtree(n).Where(i => Kind(i) == "identifier").SelectMany(i => inputs[i]).Where(e => e.Provenance.Engine == RxJsEngine))
                    yield return (input, []);
                if (role == "query" && sink.RuleId.EndsWith("-parameter-sink-summary", StringComparison.Ordinal))
                    foreach (var origin in Origins(Field(n, "object"), original, depth + 1, sink, role))
                        if (origin.Input.Tags.Contains("nextjs-app-router")) yield return origin;
                foreach (var input in inputs[Field(n, "object")].Where(e => e.RuleId.EndsWith("-serverless-request-source", StringComparison.Ordinal)))
                    yield return (input, []);
            }
            else if (Kind(n) is "binary_expression" or "template_string" or "template_substitution" or "parenthesized_expression" or "array" or "as_expression" or "non_null_expression" or "await_expression")
            {
                foreach (int child in Children(n))
                    foreach (var origin in Origins(child, original, depth + 1, sink, role)) yield return origin;
            }
        }
    }

    private bool IsBoundedStringChoice(int value, string name)
    {
        if (Kind(value) != "ternary_expression") return false;
        int condition = RuntimeOperand(Field(value, "condition"));
        if (Kind(condition) != "binary_expression" ||
            Member(Field(condition, "left"), unwrapTypeSyntax: true) != name + ".length" ||
            Literal(Field(condition, "right")).Value is not NumberLiteral) return false;
        string op = Text(Field(condition, "operator"));
        if (op is not ("<" or "<=" or ">" or ">=")) return false;
        bool shorterFirst = op[0] == '<';
        int unchanged = RuntimeOperand(Field(value, shorterFirst ? "consequence" : "alternative"));
        int clipped = RuntimeOperand(Field(value, shorterFirst ? "alternative" : "consequence"));
        if (Kind(unchanged) != "identifier" || Text(unchanged) != name || Kind(clipped) != "call_expression") return false;
        int callee = Callee(clipped);
        if (Text(Field(callee, "property")) is not ("slice" or "substring") ||
            Member(Field(callee, "object"), unwrapTypeSyntax: true) != name) return false;
        return Children(Field(clipped, "arguments")).Take(3).ToArray() is [int start, int end] &&
            Literal(start).Value is NumberLiteral && Literal(end).Value is NumberLiteral;
    }

    private static bool BoundSource(JavaScriptEvidence e) => JavaScriptAnalysis.Family(e.RuleId) is
        "nestjs-request-parameter" or "express-request-binding-source";

    private static DirectPath MakePath(JavaScriptEvidence input, JavaScriptEvidence sink, List<PathStep> aliases,
        JavaScriptEvidence? control, string[] cwes, bool guarded, string? uncertainty = null, JavaScriptEvidence? secondControl = null,
        int maximumDepth = 4)
    {
        bool syntactic = input.Tags.Contains("flow-contract:exact-node-operand");
        string state = control != null ? "Protected" : guarded || syntactic || uncertainty != null ? "Unknown" : aliases.Count == 0 ? "Direct" : "Propagated";
        List<PathStep> steps = [new("source", input.Location, input.Id), .. aliases];
        if (control != null) steps.Add(new("protection", control.Location, control.Id));
        if (secondControl != null) steps.Add(new("protection", secondControl.Location, secondControl.Id));
        steps.Add(new("sink", sink.Location, sink.Id));
        var key = new StringBuilder().Append(input.Id).Append('\0').Append(sink.Id).Append('\0').Append(state);
        foreach (var step in steps)
        {
            string kind = step.Kind == "ineffective_protection" ? "IneffectiveProtection" : char.ToUpperInvariant(step.Kind[0]) + step.Kind[1..];
            key.Append(CultureInfo.InvariantCulture, $"\0{kind}\0{step.Location.Start.ByteOffset}\0{step.Location.End.ByteOffset}");
        }
        List<string> reasons = [];
        if (input.Confidence != "high") reasons.Add("source_observation_not_high_confidence");
        if (input.Capability == "browser_input")
        {
            reasons.Add("browser_input_boundary_is_syntactic");
            if (input.Tags.Contains("postmessage")) reasons.Add("message_event_origin_validation_unverified");
            if (input.Tags.Contains("storage")) reasons.Add("browser_storage_writer_origin_unverified");
            if (input.Tags.Contains("websocket")) reasons.Add("socket_message_producer_validation_unverified");
        }
        if (input.Provenance.Engine == RxJsEngine)
            reasons.AddRange(["angular_service_response_origin_is_syntactic", "angular_rxjs_source_summary_is_syntactic"]);
        else if (input.Capability == "stored_user_content")
            reasons.Add(input.Tags.Contains("subtitle") ? "stored_file_origin_is_syntactic" : "stored_model_origin_is_syntactic");
        if (uncertainty != null) reasons.Add(uncertainty);
        if (syntactic) reasons.Add("node_explicit_operand_flow_is_syntactic");
        if (guarded)
        {
            if (!syntactic && input.Capability != "stored_user_content" && !sink.RuleId.EndsWith("-sequelize-resource-access", StringComparison.Ordinal) && !sink.RuleId.EndsWith("-nextjs-response-redirect", StringComparison.Ordinal)) reasons.Add(aliases.Count > 0 ? "node_guarded_alias_operand_flow" : "node_guarded_direct_operand_flow");
            reasons.Add("control_flow_context_not_modeled");
        }
        if (input.RuleId.EndsWith("-parameter-return-request-source", StringComparison.Ordinal)) reasons.Add("node_parameter_return_summary_is_syntactic");
        if (aliases.Any(s => s.Symbol?.Contains("bounded length/truncation choice") == true)) reasons.Add("node_value_preserving_reassignment_is_syntactic");
        if (input.Provenance.Engine == ContinuationEngine) reasons.Add("node_async_continuation_summary_is_syntactic");
        if (sink.RuleId.EndsWith("-xxe-parser-summary", StringComparison.Ordinal)) reasons.Add("node_libxml2_xxe_summary_is_syntactic");
        if (sink.RuleId.EndsWith("-parameter-sink-summary", StringComparison.Ordinal)) reasons.Add("node_parameter_sink_summary_is_syntactic");
        return new(EvidenceId.Hash("path-", key.ToString()), input.Id, sink.Id, sink.Capability, cwes, state.ToLowerInvariant(), [.. steps],
            reasons.Count > 0 ? [.. reasons] : null,
            new("mehscan bounded-local-flow 1", maximumDepth), control == null ? null : secondControl == null ? [control.Id] : [control.Id, secondControl.Id]);
    }
}
