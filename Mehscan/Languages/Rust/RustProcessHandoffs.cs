namespace Mehscan;

internal sealed partial class RustDocument
{
    private void CollectCommandHandoffs()
    {
        var constructed = observations.Values.Where(o => o.Evidence is { RuleId: ProcessRule, Kind: "resource" } &&
            o.Operands.ContainsKey("executable")).ToDictionary(o => o.Node);
        if (constructed.Count == 0) return;
        var launched = observations.Values.Where(o => o.Evidence is { RuleId: ProcessRule, Kind: "sink" })
            .SelectMany(o => o.Evidence.RelatedEvidence ?? []).ToHashSet(StringComparer.Ordinal);
        var transferred = new Dictionary<int, int>();
        foreach (int n in calls)
        {
            var call = Site(n);
            if (call.Arguments.Length == 0 || CommandBuilderMethod(call.Method) || !Admitted(n)) continue;
            string canonical = CallPath(call);
            if (canonical is "drop" or "std::mem::drop" or "core::mem::drop" or "std::mem::forget" or "core::mem::forget") continue;
            if (canonical is "Some" or "Ok" && !FeedsReturnedValue(n, Function(n))) continue;
            foreach (int argument in call.Arguments)
            {
                if (CommandConstruction(argument, 0, []) is not (>= 0 and var constructor) ||
                    !constructed.TryGetValue(constructor, out var resource) || launched.Contains(resource.Evidence.Id)) continue;
                transferred.TryAdd(constructor, n);
            }
        }
        foreach (var (node, handoff) in transferred)
        {
            var original = constructed[node];
            var operands = new Dictionary<string, int>(original.Operands, StringComparer.Ordinal);
            int argument = calls.Select(Site).Where(call => call.Node > node && call.Node < handoff && Function(call.Node) == Function(node) &&
                call.Method is "arg" or "args" && CommandConstruction(call.Receiver, 0, []) == node).Select(call => call.Arg(0)).LastOrDefault(-1);
            if (argument >= 0) operands["arguments"] = argument;
            operands["handoff"] = handoff;
            observations.Remove((ProcessRule, node));
            Catalog(node, ProcessRule, operands, "sink",
                [.. definitions[ProcessRule].Tags, "process-invocation:unresolved-execution", "process-invocation:unresolved-builder-state"]);
        }
    }
}
