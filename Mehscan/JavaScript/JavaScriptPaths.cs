using System.Globalization;
using System.Text;

namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private readonly Dictionary<(string Rule, int Node), Dictionary<string, int>> operandsBySite = [];

    private void CollectPaths()
    {
        var inputs = observations.Where(p => p.Value.Kind == "source" && p.Value.Context.Reachability.State == "reachable")
            .ToLookup(p => p.Key.Node, p => p.Value);
        if (inputs.Count == 0) return;
        var bound = observations.Where(p => BoundSource(p.Value))
            .ToLookup(p => (Scope(p.Key.Node), Text(p.Key.Node)), p => p.Value);
        var byNode = observations.ToLookup(p => p.Key.Node);
        var byId = observations.Values.DistinctBy(e => e.Id).ToDictionary(e => e.Id);
        var found = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (site, sink) in observations)
        {
            if (sink.Provenance.Engine is PasswordEngine or IdentityEngine or NodePolicyEngine || sink.Provenance.Engine == ObjectInputEngine && !sink.RuleId.EndsWith("-nextjs-whole-body-persistence", StringComparison.Ordinal) || sink.Kind != "sink" || sink.Context.Reachability.State != "reachable") continue;
            if (sink.Capability == "outbound_network_request" && runtime == "browser") continue;
            foreach (var relation in RuleCatalog.Relations.Value[sink.Capability])
            foreach (string role in relation.Inputs)
            {
                if (!operandsBySite[site].TryGetValue(role, out int operand)) continue;
                var sqlBinding = role == "query" ? byNode[site.Node].FirstOrDefault(p => p.Value.Capability == "sql_parameterization" &&
                    operandsBySite[p.Key].GetValueOrDefault("query", -1) == operand).Value : null;
                var origins = Origins(operand, operand, 0, sink, role);
                if (sqlBinding != null && operandsBySite[(sqlBinding.RuleId, site.Node)].TryGetValue("parameters", out int parameters))
                    origins = origins.Concat(Origins(parameters, parameters, 0, sink, role));
                foreach (var (input, aliases) in origins)
                {
                    if (!relation.Sources.Contains(input.Capability)) continue;
                    var control = sqlBinding ?? byNode[site.Node].FirstOrDefault(p => p.Value.Capability == relation.Protection && (p.Value.Capability != "process_argument_separation" || role == "arguments") &&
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
                    var path = MakePath(input, sink, aliases, control, relation.Cwes, guarded);
                    if (found.Add(path.Id)) Paths.Add(path);
                }
            }
        }

        IEnumerable<(JavaScriptEvidence Input, List<PathStep> Steps)> Origins(int n, int original, int depth, JavaScriptEvidence sink, string role)
        {
            if (n < 0 || depth > 4) yield break;
            foreach (var input in inputs[n]) yield return (input, []);
            if (Kind(n) == "identifier" && Lookup(Text(n), n) is {} parameter && Function(Kind(parameter.Declaration)) &&
                !writes.GetValueOrDefault(Text(n), []).Any(w => w < n && Lookup(Text(n), w) == parameter))
                foreach (var input in bound[(parameter.Declaration, Text(n))])
                    yield return (input, [new("alias", Location(original), null, "NestJS-bound parameter " + Text(n))]);
            if (Kind(n) is ("identifier" or "shorthand_property_identifier") && ValueBinding(n) is {} binding && Scope(n) == Scope(binding.Declaration))
            {
                foreach (var (input, steps) in Origins(binding.Value, original, depth + 1, sink, role))
                {
                    if (steps.Any(step => step.Kind == "protection")) yield return (input, steps);
                    else if (BoundSource(input))
                        yield return (input, [new("alias", Location(binding.Declaration), null, Text(n)), .. steps]);
                    else
                    {
                        string name = Text(n);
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
                        if (origin.Input.Capability == "credential_material" || role == "filter" && sink.Capability == "resource_access" ||
                            role == "query" && sink.RuleId.EndsWith("-parameter-sink-summary", StringComparison.Ordinal) && origin.Input.Tags.Contains("nextjs-app-router")) yield return origin;
            }
            else if (Kind(n) is "call_expression" or "new_expression")
            {
                int receiver = Field(Callee(n), "object");
                if (role == "location" && Text(Field(Callee(n), "property")) == "toString")
                    foreach (var origin in Origins(receiver, original, depth + 1, sink, role)) yield return origin;
                string target = Resolve(Member(Callee(n)), n).Name ?? "";
                if (role == "path" && target is ("path.join" or "path.resolve") || role == "location" && target == "URL")
                    foreach (int arg in Children(Field(n, "arguments")))
                        foreach (var origin in Origins(arg, original, depth + 1, sink, role))
                            if (origin.Input.Capability == "uploaded_file_path" || target == "URL" && origin.Input.Tags.Contains("nextjs-app-router")) yield return origin;
                if (role == "query" && Kind(tree[n].Parent) == "template_substitution" && !byNode[n].Any(p => p.Value.Capability == "fixed_format_transform") &&
                    !moduleNames.Any(m => m.StartsWith('.') && target.StartsWith(m + ".", StringComparison.Ordinal)))
                    foreach (int arg in Children(Field(n, "arguments")))
                        foreach (var origin in Origins(arg, original, depth + 1, sink, role)) yield return origin;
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

    private static bool BoundSource(JavaScriptEvidence e) => JavaScriptAnalysis.Family(e.RuleId) is
        "nestjs-request-parameter" or "express-request-binding-source";

    private static DirectPath MakePath(JavaScriptEvidence input, JavaScriptEvidence sink, List<PathStep> aliases,
        JavaScriptEvidence? control, string[] cwes, bool guarded, string? uncertainty = null)
    {
        bool syntactic = input.Tags.Contains("flow-contract:exact-node-operand");
        string state = control != null ? "Protected" : guarded || syntactic || uncertainty != null ? "Unknown" : aliases.Count == 0 ? "Direct" : "Propagated";
        List<PathStep> steps = [new("source", input.Location, input.Id), .. aliases];
        if (control != null) steps.Add(new("protection", control.Location, control.Id));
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
        if (input.Capability == "stored_user_content")
            reasons.Add(input.Tags.Contains("subtitle") ? "stored_file_origin_is_syntactic" : "stored_model_origin_is_syntactic");
        if (uncertainty != null) reasons.Add(uncertainty);
        if (syntactic) reasons.Add("node_explicit_operand_flow_is_syntactic");
        if (guarded)
        {
            if (!syntactic && input.Capability != "stored_user_content" && !sink.RuleId.EndsWith("-sequelize-resource-access", StringComparison.Ordinal) && !sink.RuleId.EndsWith("-nextjs-response-redirect", StringComparison.Ordinal)) reasons.Add(aliases.Count > 0 ? "node_guarded_alias_operand_flow" : "node_guarded_direct_operand_flow");
            reasons.Add("control_flow_context_not_modeled");
        }
        if (sink.RuleId.EndsWith("-parameter-sink-summary", StringComparison.Ordinal)) reasons.Add("node_parameter_sink_summary_is_syntactic");
        return new(EvidenceId.Hash("path-", key.ToString()), input.Id, sink.Id, sink.Capability, cwes, state.ToLowerInvariant(), [.. steps],
            reasons.Count > 0 ? [.. reasons] : null,
            new("mehscan bounded-local-flow 1", 4), control != null ? [control.Id] : null);
    }
}
