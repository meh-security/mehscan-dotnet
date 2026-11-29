using System.Globalization;
using System.Text;

namespace Mehscan;

internal sealed partial class RustDocument
{
    private const int FlowDepth = 4;
    private sealed record Origin(RustEvidence Source, PathStep[] Steps, RustEvidence? Control = null);
    private ILookup<int, Observation> sourceNodes = null!;
    private ILookup<int, Observation> parameterSources = null!;
    private ILookup<int, Observation> controlNodes = null!;

    private void CollectPaths()
    {
        IndexFlow();
        if (sourceNodes.Count == 0) return;
        var emitted = new HashSet<string>(StringComparer.Ordinal);
        foreach (var sink in observations.Values)
        {
            if (sink.Evidence.Kind != "sink" || sink.Evidence.Context.Reachability.State == "unreachable") continue;
            foreach (var relation in RuleCatalog.Relations.Value[sink.Evidence.Capability])
            foreach (var (role, value) in Inputs(sink, relation))
            foreach (var origin in Origins(value, 0))
            {
                if (!relation.Sources.Contains(origin.Source.Capability) || origin.Source.Id == sink.Evidence.Id ||
                    origin.Source.Context.Reachability.State == "unreachable") continue;
                RustEvidence? protection = origin.Control?.Capability == relation.Protection ? origin.Control : null;
                if (role == "parameter")
                {
                    protection = controlNodes[sink.Node].FirstOrDefault(c => c.Evidence.Capability == "sql_parameterization")?.Evidence;
                    if (protection == null) continue;
                }
                if (role.StartsWith("process_argument_", StringComparison.Ordinal))
                    protection ??= ProcessControl(sink, value);
                protection ??= Guard(sink, value, relation.Protection);
                var path = Link(origin, sink.Evidence, relation.Cwes, protection);
                if (emitted.Add(path.Id)) Paths.Add(path);
            }
        }
    }

    private void IndexFlow()
    {
        if (sourceNodes != null) return;
        sourceNodes = observations.Values.Where(o => o.Evidence.Kind == "source").ToLookup(o => o.Node);
        parameterSources = sourceNodes.SelectMany(group => group)
            .Where(o => o.Operands.ContainsKey("parameter")).ToLookup(o => o.Operands["parameter"]);
        controlNodes = observations.Values.Where(o => o.Evidence.Kind is "sanitizer" or "validation").ToLookup(o => o.Node);
    }

    private static IEnumerable<(string Role, int Value)> Inputs(Observation sink, RuleCatalog.Relation relation)
    {
        foreach (var role in relation.Inputs)
            if (role != "arguments" && sink.Operands.TryGetValue(role, out int operand)) yield return (role, operand);
        if (relation.Sink == "process_execution")
            foreach (var (role, node) in sink.Operands)
                if (role.StartsWith("process_argument_", StringComparison.Ordinal)) yield return (role, node);
        if (relation.Sink == "database_query" && sink.Evidence.Context.OperandFacts?.Any(f => f.RemainingChecks.Contains(FixedSqlProof)) == true &&
            sink.Operands.TryGetValue("parameters", out int parameters))
            yield return ("parameter", parameters);
    }

    private IEnumerable<Origin> Origins(int expression, int depth)
    {
        int n = Unwrap(expression);
        if (depth > FlowDepth || !Admitted(n)) yield break;
        foreach (var evidence in sourceNodes[n]) yield return new(evidence.Evidence, []);
        if (Kind(n) == "identifier")
        {
            foreach (var origin in IdentifierOrigins(n, Text(n), depth, macro: false)) yield return origin;
            yield break;
        }
        if (Kind(n) == "macro_invocation")
        {
            if (Macro(n) != "format") yield break;
            var arguments = Children(Children(n).LastOrDefault(-1)).ToArray();
            if (arguments.Length == 0 || String(arguments[0]) is not {} format) yield break;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var name in FormatNames(format))
            {
                if (!seen.Add(name)) continue;
                foreach (var origin in IdentifierOrigins(n, name, depth + 1, macro: true)) yield return origin;
            }
            foreach (int a in arguments.Skip(1))
            foreach (var origin in Origins(a, depth + 1)) yield return origin;
            yield break;
        }
        if (Kind(n) == "call_expression")
        {
            var call = Site(n);
            var sanitizer = controlNodes[n].FirstOrDefault(c => c.Evidence.Capability is "html_encoding" or "url_parsing" or "path_canonicalization");
            if (sanitizer != null && sanitizer.Operands.TryGetValue("value", out int operand))
            {
                foreach (var origin in Origins(operand, depth + 1)) yield return origin with { Control = sanitizer.Evidence };
            }
            else if (call.Receiver >= 0 && IsValueMethod(call.Method))
            {
                foreach (var origin in Origins(call.Receiver, depth + 1)) yield return origin;
            }
            else if (call.Receiver < 0 && CallPath(call) is "String::from" or "std::string::String::from")
            {
                foreach (var origin in Origins(call.Arg(0), depth + 1)) yield return origin;
            }
            yield break;
        }
        if (Kind(n) == "field_expression")
        {
            foreach (var origin in Origins(Field(n, "value"), depth + 1)) yield return origin;
            yield break;
        }
        if (Kind(n) is "binary_expression" or "index_expression" or "array_expression" or "tuple_expression")
            foreach (int child in Children(n))
            foreach (var origin in Origins(child, depth + 1)) yield return origin;
    }

    private IEnumerable<Origin> IdentifierOrigins(int use, string name, int depth, bool macro)
    {
        if (Lookup(use, name) is not {} binding || !Stable(binding, use)) yield break;
        foreach (var parameter in parameterSources[binding.Name])
        {
            string label = macro ? "Rust format input " + name : "Rust HTTP extractor-bound parameter " + name;
            if (forwardedOrigins.TryGetValue(binding.Name, out var distant))
                yield return distant with { Steps = [..distant.Steps, new("alias", Location(use), null, label)] };
            else
                yield return new(parameter.Evidence, [new("alias", Location(use), null, label)]);
        }
        if (binding.Value < 0) yield break;
        foreach (var origin in Origins(binding.Value, depth + 1))
            yield return origin with { Steps = [..origin.Steps, new(origin.Steps.Length == 0 ? "assignment" : "alias", Location(binding.Site), null, name)] };
    }

    private static bool IsValueMethod(string name) => name is "unwrap" or "unwrap_or" or "unwrap_or_default" or "expect" or "to_owned" or
        "to_string" or "as_ref" or "as_str" or "as_bytes" or "into_inner" or "clone" or "trim" or "join" or "strip_prefix" or
        "escape_default" or "ok" or "copied" or "cloned" or "map_err" or "ok_or" or "ok_or_else";

    private static IEnumerable<string> FormatNames(string template)
    {
        for (int i = 0; i < template.Length; i++)
        {
            if (template[i] != '{' || i + 1 >= template.Length) continue;
            if (template[i + 1] == '{') { i++; continue; }
            int end = template.IndexOf('}', i + 1);
            if (end < 0) yield break;
            string name = template[(i + 1)..end].Split(':', 2)[0].Trim();
            if (name.Length > 0 && (name[0] == '_' || char.IsLetter(name[0])) &&
                name.All(c => c == '_' || char.IsLetterOrDigit(c))) yield return name;
            i = end;
        }
    }

    private RustEvidence? ProcessControl(Observation sink, int value)
    {
        if (sink.Operands.TryGetValue("command", out int command) && Literal(command).Value is StringLiteral { Value: var executable } &&
            executable is not ("sh" or "bash" or "zsh" or "dash" or "ksh" or "fish" or "cmd" or "cmd.exe" or "powershell" or "pwsh") &&
            !executable.EndsWith("/sh", StringComparison.Ordinal) && !executable.EndsWith("/bash", StringComparison.Ordinal))
        {
            return observations.Values.FirstOrDefault(o => o.Evidence.Capability == "process_argument_separation" &&
                o.Operands.TryGetValue("command", out int program) && program == command &&
                o.Operands.TryGetValue("arguments", out int argument) && argument == value)?.Evidence;
        }
        return null;
    }

    private RustEvidence? Guard(Observation sink, int value, string? capability)
    {
        if (capability is not ("path_containment_check" or "url_destination_validation")) return null;
        int n = Unwrap(value);
        if (Kind(n) != "identifier" || Lookup(n, Text(n)) is not {} binding || !Stable(binding, n)) return null;
        for (int child = sink.Node, parent = Parent(child); parent >= 0; child = parent, parent = Parent(child))
        {
            if (Kind(parent) != "if_expression" || child != Field(parent, "consequence")) continue;
            int condition = Field(parent, "condition");
            if (condition < 0) continue;
            var candidates = observations.Values.Where(o => o.Evidence.Capability == capability && Inside(o.Node, condition) &&
                PositiveConjunct(o.Node, condition) && UsesBinding(o, binding)).ToArray();
            if (capability == "path_containment_check" && candidates.FirstOrDefault(o =>
                Ancestor(o.Node, "call_expression") is >= 0 and var test && test != o.Node && Inside(test, condition) && Site(test).Method == "is_ok") is {} containment)
                return containment.Evidence;
            if (capability == "url_destination_validation" && candidates.Any(o => o.Operands.ContainsKey("allowed_host") || o.Operands.ContainsKey("allowlist")) &&
                candidates.FirstOrDefault(o => !o.Operands.ContainsKey("allowed_host") && !o.Operands.ContainsKey("allowlist")) is {} scheme)
                return scheme.Evidence;
        }
        return null;
    }

    private bool PositiveConjunct(int node, int condition)
    {
        for (int n = Parent(node); n >= 0 && Inside(n, condition); n = Parent(n))
        {
            string kind = Kind(n);
            if (kind == "binary_expression" && Named(n, "operator") != "&&") return false;
            if (kind is "unary_expression" or "closure_expression") return false;
        }
        return true;
    }

    private bool UsesBinding(Observation observation, Binding binding)
    {
        int use = Unwrap(observation.Operands.GetValueOrDefault("path", observation.Operands.GetValueOrDefault("endpoint", -1)));
        return Kind(use) == "identifier" && Lookup(use, Text(use)) == binding;
    }

    private static DirectPath Link(Origin origin, RustEvidence sink, string[] cwes, RustEvidence? protection)
    {
        var input = origin.Source;
        string state = protection != null ? "Protected" : origin.Steps.Length == 0 ? "Direct" : "Propagated";
        List<PathStep> steps = [new("source", input.Location, input.Id), ..origin.Steps];
        if (protection != null) steps.Add(new("protection", protection.Location, protection.Id));
        steps.Add(new("sink", sink.Location, sink.Id));
        var key = new StringBuilder().Append(input.Id).Append('\0').Append(sink.Id).Append('\0').Append(state);
        foreach (var step in steps)
            key.Append(CultureInfo.InvariantCulture, $"\0{char.ToUpperInvariant(step.Kind[0])}{step.Kind[1..]}\0{step.Location.Start.ByteOffset}\0{step.Location.End.ByteOffset}");
        return new(EvidenceId.Hash("path-", key.ToString()), input.Id, sink.Id, sink.Capability, cwes, state.ToLowerInvariant(), [..steps],
            input.Confidence == "high" ? null : ["source_observation_not_high_confidence"],
            new("mehscan bounded-local-flow 1", FlowDepth), protection == null ? null : [protection.Id]);
    }
}
