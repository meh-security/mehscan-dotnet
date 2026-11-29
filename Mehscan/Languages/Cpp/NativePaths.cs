using System.Globalization;
using System.Text;

namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const int FlowDepth = 4;
    private readonly record struct LocalOrigin(CallEvidence Source, PathStep[] Steps);

    private void LinkLocalInputs()
    {
        var sourceInputs = Evidence.Where(item => item.RuleId == NativeInputRule &&
            item.Availability.State != "excluded" && item.Reachability.State != "unreachable").ToArray();
        if (sourceInputs.Length == 0) return;
        var sources = sourceInputs.ToDictionary(e => NodeFor(e.Location));
        var buffers = sources.Where(pair => pair.Value.Captures.ContainsKey("value"))
            .Select(pair => (Item: pair.Value, Output: NodeFor(pair.Value.Captures["value"].Location), Site: pair.Key))
            .OrderByDescending(buffer => buffer.Site).ToArray();

        foreach (var sink in Evidence)
        {
            if (sink.Kind != "sink" || sink.Availability.State == "excluded" || sink.Reachability.State == "unreachable") continue;
            if (sink.Capability == "buffer_write" && sink.Callee.Canonical == null) continue;
            var relations = RuleCatalog.Relations.Value[sink.Capability];
            if (!relations.Any()) continue;
            int node = NodeFor(sink.Location);
            if (Function(node) is not (>= 0 and var scope) || !Scopes().TryGetValue(scope, out var sites)) continue;
            foreach (var relation in relations)
            {
                if (!relation.Sources.Contains("external_input")) continue;
                var cwes = relation.Cwes.Intersect(sink.CweCandidates, StringComparer.Ordinal).ToArray();
                if (cwes.Length == 0) continue;
                CallEvidence? control = null;
                if (sink.Capability == "buffer_write" && evidenceIndices.TryGetValue(sink.Id + "-capacity", out int proof))
                    control = Evidence[proof];
                List<LocalOrigin>? streamOrigins = null;
                foreach (string role in relation.Inputs)
                {
                    if (!sink.Captures.TryGetValue(role, out var operand)) continue;
                    if (TraceInput(NodeFor(operand.Location), scope, sites, sources, buffers, role == "size", 0) is not {} origin) continue;
                    if (!IsStreamRead(origin.Source))
                    {
                        AddInputPath(origin, sink, cwes, control);
                        continue;
                    }
                    streamOrigins ??= [];
                    int existing = streamOrigins.FindIndex(o => o.Source.Id == origin.Source.Id);
                    if (existing < 0) streamOrigins.Add(origin);
                    else if (origin.Steps.Length > streamOrigins[existing].Steps.Length) streamOrigins[existing] = origin;
                }
                if (streamOrigins == null) continue;
                foreach (var origin in streamOrigins) AddInputPath(origin, sink, cwes, control);
            }
        }
    }

    private LocalOrigin? TraceInput(int node, int scope, FunctionSites sites, IReadOnlyDictionary<int, CallEvidence> sources,
        (CallEvidence Item, int Output, int Site)[] buffers, bool sizeOperand, int depth)
    {
        node = Unwrap(node);
        if (depth > FlowDepth || !Applicable(node)) return null;
        if (Kind(node) == "call_expression")
        {
            if (sizeOperand && streamCounts?.TryGetValue(node, out var count) == true)
                return StreamOrigin(count, new("assignment", Locate(node), null, "byte count reported by gcount"));
            if (sources.TryGetValue(node, out var input))
            {
                if (!input.Captures.ContainsKey("value") && GlobalApi(Site(node)) == "getenv") return new(input, []);
                if (sizeOperand && input.Callee.Canonical is "fread" or "getline" or "getdelim" ||
                    !sizeOperand && input.Callee.Canonical == "fgets") return StreamOrigin(input);
            }
            if (!sizeOperand && TryStringData(node, out int receiver))
                return TraceInput(receiver, scope, sites, sources, buffers, sizeOperand: false, depth + 1);
        }
        if (Kind(node) != "identifier") return null;
        var (initializer, value) = AssignedValue(sites, node);
        foreach (var (source, output, producerNode) in buffers)
        {
            bool stream = IsStreamRead(source);
            if (producerNode <= initializer || producerNode >= node || Function(producerNode) != scope ||
                !SameLocal(output, node) || !Unchanged(sites, node, producerNode, node) || !Covers(producerNode, node) ||
                !Dominates(producerNode, node) || !stream && GlobalApi(Site(producerNode)).Length == 0 ||
                stream && !StreamOutputStable(sites, node, producerNode)) continue;
            return StreamOrigin(source);
        }
        if (initializer < 0 || !Dominates(initializer, node) || !Covers(initializer, node) ||
            TraceInput(value, scope, sites, sources, buffers, sizeOperand, depth + 1) is not {} origin) return null;
        return new(origin.Source, [..origin.Steps, new("assignment", Locate(initializer), null, Text(node))]);
    }

    private static bool IsStreamRead(CallEvidence item) => item.OperandFacts is [{ Role: "stream_read_result" }, ..];

    private bool TryStringData(int node, out int receiver)
    {
        receiver = -1;
        if (tree.Language != AstGrep.Language.Cpp) return false;
        Call call = Site(node);
        return call.Args.Length == 0 && Member(call, out receiver, out string member) && member is "c_str" or "data" &&
            Names.StandardStreamType(Field(Declares(receiver), "type")) == "string" && !Names.Macro(member, node);
    }

    private LocalOrigin StreamOrigin(CallEvidence source, PathStep? result = null)
    {
        PathStep[] steps = source.Provenance.Engine == StreamReadEngine && source.RelatedEvidence is { Length: > 0 } origins
            ? [.. origins.Where(evidenceIndices.ContainsKey).Select(id => Step("assignment", Evidence[evidenceIndices[id]]))] : [];
        return new(source, result == null ? steps : [.. steps, result]);
    }

    private bool StreamOutputStable(FunctionSites sites, int target, int producer)
    {
        foreach (var call in sites.Calls)
        {
            if (call.Node <= producer || Inside(call.Node, producer)) continue;
            if (call.Node >= target) break;
            if (!Inside(target, call.Node) && Applicable(call.Node) && !OppositeBranches(call.Node, target) && TouchesStream(call, target)) return false;
        }
        foreach (int update in sites.Changes)
        {
            if (update <= producer) continue;
            if (update >= target) break;
            int destination = Field(update, Kind(update) == "update_expression" ? "argument" : "left");
            if (Kind(destination) == "subscript_expression" && SameLocal(Field(destination, "argument"), target) &&
                Applicable(update) && !OppositeBranches(update, target)) return false;
        }
        return true;
    }

    private int NodeFor(Location location)
    {
        int start = location.Start.ByteOffset, end = location.End.ByteOffset;
        int lo = 0, hi = tree.Count;
        while (lo < hi)
        {
            int mid = lo + (hi - lo) / 2;
            if (tree[mid].Start < start) lo = mid + 1;
            else hi = mid;
        }
        for (int i = lo; i < tree.Count && tree[i].Start == start; i++)
            if (tree[i].End == end && tree[i].Named && !tree[i].Extra) return i;
        return -1;
    }

    private void AddInputPath(LocalOrigin trace, CallEvidence sink, string[] cwes, CallEvidence? control)
    {
        string state = control != null ? "Protected" : trace.Steps.Length == 0 ? "Direct" : "Propagated";
        PathStep[] steps = [Step("source", trace.Source), ..trace.Steps,
            ..(control == null ? [] : new[] { Step("protection", control) }), Step("sink", sink)];
        Paths.Add(new(FlowId(trace.Source, sink, state, steps), trace.Source.Id, sink.Id, sink.Capability, cwes, state.ToLowerInvariant(),
            steps, trace.Source.Confidence == "high" ? null : ["source_observation_not_high_confidence"],
            new("mehscan bounded-local-flow 1", FlowDepth), control == null ? null : [control.Id]));
    }

    private static string FlowId(CallEvidence from, CallEvidence to, string state, PathStep[] steps)
    {
        var key = new StringBuilder().Append(from.Id).Append('\0').Append(to.Id).Append('\0').Append(state);
        foreach (var s in steps)
            key.Append(CultureInfo.InvariantCulture, $"\0{char.ToUpperInvariant(s.Kind[0])}{s.Kind[1..]}\0{s.Location.Start.ByteOffset}\0{s.Location.End.ByteOffset}");
        return EvidenceId.Hash("path-", key.ToString());
    }
}
