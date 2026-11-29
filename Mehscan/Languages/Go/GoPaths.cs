using System.Globalization;
using System.Text;

namespace Mehscan;

internal sealed partial class GoDocument
{
    private const int FlowDepth = 4;
    private sealed record Origin(GoEvidence Source, PathStep[] Steps, GoEvidence? Protection = null);
    private ILookup<int, Observation>? sources;
    private ILookup<int, Observation>? controls;

    private void IndexPathOrigins()
    {
        sources ??= observations.Values.Where(o => o.Item.Kind == "source").ToLookup(o => o.Node);
        controls ??= observations.Values.Where(o => o.Item.Kind is "sanitizer" or "validation").ToLookup(o => o.Node);
    }

    private void CollectPaths()
    {
        sources ??= observations.Values.Where(o => o.Item.Kind == "source").ToLookup(o => o.Node);
        if (sources.Count == 0) return;
        controls = observations.Values.Where(o => o.Item.Kind is "sanitizer" or "validation").ToLookup(o => o.Node);
        var emitted = new HashSet<string>(StringComparer.Ordinal);
        foreach (var sink in observations.Values)
        {
            if (sink.Item.Kind != "sink" || sink.Item.Tags.Contains("query-role:structured-filter")) continue;
            foreach (var relation in RuleCatalog.Relations.Value[sink.Item.Capability])
            foreach (var (role, value) in PathInputs(sink, relation))
            foreach (var origin in Origins(value, role, 0))
            {
                if (!relation.Sources.Contains(origin.Source.Capability)) continue;
                var protection = origin.Protection?.Capability == relation.Protection ? origin.Protection : null;
                if (protection == null && role == "parameter")
                    protection = controls![sink.Node].FirstOrDefault(c => c.Item.Capability == "sql_parameterization")?.Item;
                if (role == "parameter" && protection == null) continue;
                if (protection?.Capability == "html_encoding" && !HtmlTextBoundary(sink)) protection = null;
                if (protection == null && role == "argument")
                    protection = controls![OriginValue(Site(sink.Node).Receiver)].FirstOrDefault(c => c.Item.Capability == "process_argument_separation")?.Item;
                protection ??= Guard(sink, value, relation.Protection);
                var path = Link(origin, sink.Item, relation.Cwes, protection);
                if (emitted.Add(path.Id)) Paths.Add(path);
            }
        }
    }

    private bool HtmlTextBoundary(Observation sink)
    {
        if (sink.Item.RuleId == "go-html-output") return sink.Item.SymbolResolution?.Canonical == "html/template.HTML";
        if (sink.Item.RuleId != "go-fprintf-http-html-output" || String(Site(sink.Node).Arg(1)) is not {} format ||
            format.Contains("<script", StringComparison.OrdinalIgnoreCase) || format.Contains("<style", StringComparison.OrdinalIgnoreCase)) return false;
        int slot = format.IndexOf('%');
        return slot > 0 && slot == format.LastIndexOf('%') && format.AsSpan(slot).StartsWith("%s", StringComparison.Ordinal) &&
            format.AsSpan(0, slot).LastIndexOf('>') > format.AsSpan(0, slot).LastIndexOf('<');
    }

    private static IEnumerable<(string Role, int Node)> PathInputs(Observation sink, RuleCatalog.Relation relation)
    {
        foreach (string role in relation.Inputs)
            if (role != "arguments" && sink.Operands.TryGetValue(role, out int n)) yield return (role, n);
        if (relation.Sink == "process_execution")
            foreach (var (key, operand) in sink.Operands)
                if (key.StartsWith("process_argument_", StringComparison.Ordinal)) yield return ("argument", operand);
        if (relation.Sink == "database_query" && sink.Item.Context.OperandFacts?.Any(f => f.RemainingChecks.Contains(FixedSqlProof)) == true)
            foreach (var (key, operand) in sink.Operands)
                if (key is "arguments" or "parameters" || key.StartsWith("bound_argument_", StringComparison.Ordinal)) yield return ("parameter", operand);
        if (relation.Sink == "outbound_network_request" && sink.Operands.TryGetValue("request", out int request))
            yield return ("endpoint", request);
    }

    private IEnumerable<Origin> Origins(int expression, string role, int depth)
    {
        int n = Unwrap(expression);
        if (!Valid(n) || depth > FlowDepth) yield break;
        foreach (var source in sources![n]) yield return new(source.Item, []);
        if (Kind(n) == "identifier" && Lookup(n) is { Value: >= 0, Slot: 0 } binding && Initializer(n) >= 0)
        {
            foreach (var upstream in Origins(binding.Value, role, depth + 1))
                yield return upstream with { Steps = [.. upstream.Steps, new(upstream.Steps.Length == 0 ? "assignment" : "alias", Location(binding.Declaration), null, Text(n))] };
            yield break;
        }
        if (Kind(n) == "call_expression")
        {
            var call = Site(n);
            var control = controls![n].FirstOrDefault(c => c.Item.Capability is "html_encoding" or "ldap_filter_encoding");
            if (control != null && call.Arg(0) >= 0)
            {
                foreach (var upstream in Origins(call.Arg(0), role, depth + 1)) yield return upstream with { Protection = control.Item };
                yield break;
            }
            foreach (int operand in TransferArguments(call, role))
            foreach (var upstream in Origins(operand, role, depth + 1))
                yield return upstream;
            yield break;
        }
        foreach (int child in TransferNodes(n))
        foreach (var origin in Origins(child, role, depth + 1))
            yield return origin;
    }

    private IEnumerable<int> TransferNodes(int n) => Kind(n) switch
    {
        "binary_expression" when Name(n, "operator") == "+" => [Field(n, "left"), Field(n, "right")],
        "selector_expression" or "index_expression" or "slice_expression" or "type_assertion_expression" => [Field(n, "operand")],
        "type_conversion_expression" or "unary_expression" => [Field(n, "operand")],
        "composite_literal" => [Field(n, "body")],
        "keyed_element" => [Field(n, "value")],
        "literal_value" or "literal_element" => Children(n),
        _ => []
    };

    private IEnumerable<int> TransferArguments(Call call, string role)
    {
        if (call.Canonical is "fmt.Sprintf" or "fmt.Sprint" or "strings.Join" or "strings.TrimSpace" or "strings.TrimPrefix" or "strings.ToLower" or
            "path.Join" or "path/filepath.Join" or "path/filepath.Clean" or "path/filepath.Base" or "path/filepath.Abs" or "path/filepath.EvalSymlinks" or
            "net/url.Parse" or "net/url.ParseRequestURI" or "bytes.NewReader" or "bytes.NewBuffer" or "strings.NewReader" or "io.ReadAll" or "io/ioutil.ReadAll") return call.Args;
        if (call.Canonical is "net/http.NewRequest" or "net/http.NewRequestWithContext" && role == "endpoint")
            return [call.Arg(call.Method == "NewRequest" ? 1 : 2)];
        if (call.Canonical is "net/http.MaxBytesReader" && role is "body" or "payload") return [call.Arg(1)];
        if (call.Receiver < 0 && call.Method is "string" && Lookup(call.Function) == null) return call.Args;
        if (call.Method == "String" && Type(call.Receiver) == "net/url.URL") return [call.Receiver];
        return [];
    }

    private GoEvidence? Guard(Observation sink, int operand, string? capability)
    {
        if (capability is not ("path_containment_check" or "redirect_destination_validation" or "url_destination_validation")) return null;
        int owner = Function(sink.Node);
        foreach (var control in observations.Values)
        {
            if (control.Item.Capability != capability || control.Node >= sink.Node || Function(control.Node) != owner) continue;
            int branch = tree.Ancestors(control.Node).FirstOrDefault(i => Kind(i) == "if_statement", -1);
            if (branch < 0) continue;
            int expression = Unwrap(Field(branch, "condition")), accepted = Field(branch, "consequence");
            bool pass = expression == control.Node && Contains(accepted, sink.Node);
            bool earlyExit = Kind(expression) == "unary_expression" && Name(expression, "operator") == "!" &&
                Unwrap(Field(expression, "operand")) == control.Node && Field(branch, "alternative") < 0 &&
                LastStatement(accepted) is int last && Kind(last) == "return_statement" && tree[branch].Next <= sink.Node && Contains(tree[branch].Parent, sink.Node);
            if (!pass && !earlyExit) continue;
            if (control.Operands.Values.Any(value => SameValue(value, operand))) return control.Item;
        }
        return null;
    }

    private int LastStatement(int block)
    {
        int last = Children(block).LastOrDefault(-1);
        return Kind(last) == "statement_list" ? Children(last).LastOrDefault(-1) : last;
    }

    private bool SameValue(int a, int b)
    {
        a = Unwrap(a);
        b = Unwrap(b);
        if (a == b) return a >= 0;
        if (Lookup(a) is not {} binding || Lookup(b) != binding || addresses.Contains(Text(binding.Name))) return false;
        return Stable(binding, Math.Max(a, b));
    }

    private static DirectPath Link(Origin origin, GoEvidence sink, string[] cwes, GoEvidence? protection, bool fieldConstructor = false)
    {
        var input = origin.Source;
        string state = protection != null ? "Protected" : origin.Steps.Length == 0 ? "Direct" : "Propagated";
        List<PathStep> steps = [new("source", input.Location, input.Id), .. origin.Steps];
        if (protection != null) steps.Add(new("protection", protection.Location, protection.Id));
        steps.Add(new("sink", sink.Location, sink.Id));
        var key = new StringBuilder().Append(input.Id).Append('\0').Append(sink.Id).Append('\0').Append(state);
        foreach (var step in steps)
            key.Append(CultureInfo.InvariantCulture, $"\0{char.ToUpperInvariant(step.Kind[0])}{step.Kind[1..]}\0{step.Location.Start.ByteOffset}\0{step.Location.End.ByteOffset}");
        return new(EvidenceId.Hash("path-", key.ToString()), input.Id, sink.Id, sink.Capability, cwes,
            state.ToLowerInvariant(), [.. steps], input.Confidence == "high" ? null : ["source_observation_not_high_confidence"],
            fieldConstructor ? new("mehscan go-field-constructor-flow 1", FieldTraceDepth) : new("mehscan bounded-local-flow 1", FlowDepth),
            protection == null ? null : [protection.Id]);
    }
}
