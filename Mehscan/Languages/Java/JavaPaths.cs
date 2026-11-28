using System.Globalization;
using System.Text;

namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const int MaximumFlowDepth = 4;
    private sealed record Origin(JavaEvidence Source, PathStep[] Steps, JavaEvidence? Protection = null);
    private ILookup<int, Observation>? sourceSites;
    private ILookup<int, Observation>? controlSites;

    private void CollectPaths()
    {
        sourceSites = observations.Values.Where(o => o.Item.Kind == "source" && o.Item.Context.Reachability.State == "reachable").ToLookup(o => o.Node);
        if (sourceSites.Count == 0 && parameterSources.Count == 0) return;
        controlSites = observations.Values.Where(o => o.Item.Kind is "validation" or "sanitizer" && o.Item.Context.Reachability.State == "reachable")
            .ToLookup(o => o.Node);
        var emitted = new HashSet<string>(StringComparer.Ordinal);
        foreach (var sink in observations.Values)
        {
            if (sink.Item.Kind != "sink" || sink.Item.Context.Reachability.State != "reachable" || sink.Item.Context.ResourcePolicy?.State == "owner_scoped") continue;
            foreach (var relation in RuleCatalog.Relations.Value[sink.Item.Capability])
            foreach (string role in relation.Inputs)
            {
                foreach (int operand in PathOperands(sink, role))
                foreach (var origin in Origins(operand, role, 0))
                {
                    if (!relation.Sources.Contains(origin.Source.Capability)) continue;
                    var protection = origin.Protection;
                    if (protection?.Capability != relation.Protection) protection = null;
                    if (relation.Protection == "process_argument_separation" && role == "arguments")
                        protection ??= ArgumentSeparation(sink);
                    protection ??= BranchProtection(sink, operand, relation.Protection);
                    bool conditional = Guarded(sink.Node) || Guarded(operand);
                    var path = Link(origin, sink.Item, relation.Cwes, protection, conditional);
                    if (emitted.Add(path.Id)) Paths.Add(path);
                }
            }
        }
    }

    private static IEnumerable<int> PathOperands(Observation sink, string role)
    {
        if (role == "arguments" && sink.Item.Capability == "process_execution")
        {
            foreach (var (kind, node) in sink.Operands)
                if (kind.StartsWith("process_argument_", StringComparison.Ordinal)) yield return node;
            yield break;
        }
        if (sink.Operands.TryGetValue(role, out int operand)) yield return operand;
    }

    private IEnumerable<Origin> Origins(int n, string role, int depth)
    {
        if (n < 0 || depth > MaximumFlowDepth || !Valid(n)) yield break;
        n = Unwrap(n);
        foreach (var source in sourceSites![n])
            yield return new(source.Item, source.Item.RuleId == StoredSource ? storedSteps.GetValueOrDefault(n, []) : []);
        if (Kind(n) == "identifier" && Lookup(n) is {} binding && !binding.IsField)
        {
            bool reassigned = writes.GetValueOrDefault(binding.Name, []).Any(write => write < n);
            if (!reassigned && parameterSources.TryGetValue(binding.Name, out var parameter))
                yield return new(parameter.Evidence, [.. parameter.Steps, new("alias", Location(n), null, "Spring MVC-bound parameter " + Text(n))]);
            else if (!reassigned && Stable(binding, n) && !Contains(binding.Value, n))
                foreach (var origin in Origins(binding.Value, role, depth + 1))
                    yield return origin with { Steps = [.. origin.Steps, new(origin.Steps.Length == 0 ? "assignment" : "alias",
                        Location(tree[binding.Name].Parent), null, Text(n))] };
            yield break;
        }

        if (Kind(n) == "binary_expression" && FieldText(n, "operator") == "+")
        {
            foreach (int side in new[] { Field(n, "left"), Field(n, "right") })
            foreach (var origin in Origins(side, role, depth + 1))
                yield return origin;
            yield break;
        }
        foreach (var control in controlSites![n])
        {
            if (control.Item.Capability != "html_encoding" || !control.Item.Tags.Any(tag => tag is "html_text" or "html_fragment") ||
                !control.Operands.TryGetValue("value", out int value)) continue;
            foreach (var origin in Origins(value, role, depth + 1))
                yield return origin with { Protection = control.Item };
        }

        if (role == "filter" && RequestAccessorReceiver(n) is int model && model >= 0)
            foreach (var origin in Origins(model, role, depth + 1))
                yield return origin with { Steps = [.. origin.Steps, new("alias", Location(n), null, Operation(n))] };

        if (role is "path" or "root" or "filesystem_source" or "endpoint" or "destination" or "location" or "payload" or "content")
            foreach (int input in WrapperOperands(n, role))
            foreach (var origin in Origins(input, role, depth + 1))
                yield return origin;
    }

    private IEnumerable<int> WrapperOperands(int n, string role)
    {
        bool path = role is "path" or "root" or "filesystem_source";
        bool endpoint = role is "endpoint" or "destination" or "location";
        string operation = Operation(n);
        int receiver = Receiver(n);
        if (Kind(n) == "object_creation_expression")
        {
            if (path && TypeMatches(FieldText(n, "type"), "java.io.File") ||
                endpoint && TypeAny(FieldText(n, "type"), NetworkAddressTypes) ||
                role is "payload" or "content" && TypeAny(FieldText(n, "type"), InputWrappers))
                return Args(n).Take(2);
        }
        if (Kind(n) == "method_invocation")
        {
            if (path && ((operation == "get" && StaticCall(n, "java.nio.file.Paths")) || (operation == "of" && StaticCall(n, "java.nio.file.Path"))))
                return Args(n);
            if (path && Instance(receiver, "java.nio.file.Path"))
            {
                if (operation == "resolve") return Args(n).Take(1);
                if (operation is "normalize" or "toRealPath" or "toAbsolutePath" or "toFile") return [receiver];
            }
            if (endpoint && UriCreation(n)) return Args(n).Take(1);
            if (endpoint && operation is "toString" or "toASCIIString" && Args(n).Length == 0 && UriCreation(ValueOrigin(receiver))) return [receiver];
            if (endpoint && operation == "toURL" && Instance(receiver, "java.net.URI")) return [receiver];
            if (endpoint && operation is "uri" or "newBuilder" && Instance(n, "java.net.http.HttpRequest.Builder")) return Args(n).Take(1);
            if (endpoint && operation == "build" && Instance(receiver, "java.net.http.HttpRequest.Builder")) return [receiver];
        }
        return [];
    }
    private static readonly string[] NetworkAddressTypes = ["java.net.URI", "java.net.URL"];
    private static readonly string[] InputWrappers = ["java.io.ByteArrayInputStream", "java.io.BufferedInputStream", "java.io.StringReader", "org.xml.sax.InputSource"];

    private JavaEvidence? BranchProtection(Observation sink, int operand, string? capability)
    {
        if (capability is not ("path_containment_check" or "redirect_destination_validation")) return null;
        foreach (var control in observations.Values)
        {
            if (control.Item.Capability != capability || control.Item.RuleId == "java-redirect-destination-validation" ||
                control.Node >= sink.Node || Method(control.Node) != Method(sink.Node) ||
                !control.Operands.TryGetValue(capability == "path_containment_check" ? "path" : "location", out int checkedOperand) ||
                !SameValue(checkedOperand, operand)) continue;
            int branch = Ancestor(control.Node, kind => kind == "if_statement");
            if (branch < 0) continue;
            int test = Unwrap(Field(branch, "condition"));
            int accepted = Field(branch, "consequence");
            if (test == control.Node && Contains(accepted, sink.Node)) return control.Item;
            if (Kind(test) == "unary_expression" && FieldText(test, "operator") == "!" &&
                Unwrap(Field(test, "operand")) == control.Node && Exits(accepted) && tree[branch].Next <= sink.Node &&
                Contains(tree[branch].Parent, sink.Node)) return control.Item;
        }
        return null;
    }

    private bool SameValue(int left, int right)
    {
        left = Unwrap(left);
        right = Unwrap(right);
        if (left == right) return true;
        if (Lookup(left) is not {} binding || Lookup(right) != binding) return false;
        int earliest = Math.Min(left, right), latest = Math.Max(left, right);
        return !writes.GetValueOrDefault(binding.Name, []).Any(write => write > earliest && write < latest);
    }

    private bool Exits(int n)
    {
        if (Kind(n) is "throw_statement" or "return_statement") return true;
        return Kind(n) == "block" && Kind(Named(n).LastOrDefault(-1)) is "throw_statement" or "return_statement";
    }

    private bool Guarded(int n) => tree.Ancestors(n).TakeWhile(a => !MethodDeclaration(Kind(a))).Any(a =>
        Kind(a) is "if_statement" or "switch_expression" or "ternary_expression" or "for_statement" or "while_statement" or "catch_clause");

    private static DirectPath Link(Origin origin, JavaEvidence sink, string[] cwes, JavaEvidence? protection, bool conditional)
    {
        var input = origin.Source;
        string state = protection != null ? "Protected" : conditional ? "Unknown" : origin.Steps.Length == 0 ? "Direct" : "Propagated";
        List<PathStep> steps = [new("source", input.Location, input.Id), .. origin.Steps];
        if (protection != null) steps.Add(new("protection", protection.Location, protection.Id));
        steps.Add(new("sink", sink.Location, sink.Id));
        var key = new StringBuilder().Append(input.Id).Append('\0').Append(sink.Id).Append('\0').Append(state);
        foreach (var step in steps)
            key.Append(CultureInfo.InvariantCulture, $"\0{char.ToUpperInvariant(step.Kind[0])}{step.Kind[1..]}\0{step.Location.Start.ByteOffset}\0{step.Location.End.ByteOffset}");
        List<string> reasons = [];
        if (input.Confidence != "high") reasons.Add("source_observation_not_high_confidence");
        if (protection?.Capability == "process_argument_separation") reasons.Add("java_process_argument_behavior_unverified");
        if (input.RuleId == StoredSource) reasons.Add("stored_model_origin_is_syntactic");
        if (conditional && protection == null) reasons.Add("control_flow_context_not_modeled");
        return new(EvidenceId.Hash("path-", key.ToString()), input.Id, sink.Id, sink.Capability, cwes, state.ToLowerInvariant(), [.. steps],
            reasons.Count > 0 ? [.. reasons] : null, new("mehscan bounded-local-flow 1", MaximumFlowDepth),
            protection == null ? null : [protection.Id]);
    }
}
