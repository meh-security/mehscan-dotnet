namespace Mehscan;

internal sealed partial class RustProject
{
    internal void LinkInputs(RustDocument[] documents)
    {
        if (documents.Length < 2) return;
        var available = documents.ToHashSet();
        var candidates = new Dictionary<RustSite, RustDocument.ForwardedInput?>();
        foreach (var caller in documents)
        foreach (var transfer in caller.CrossFileInputs(available))
        {
            var target = transfer.Parameter;
            if (!candidates.TryAdd(target, transfer)) candidates[target] = null;
        }
        foreach (var candidate in candidates.Values.OfType<RustDocument.ForwardedInput>())
            candidate.Parameter.Document.AttachInput(candidate);
    }
}

internal sealed partial class RustDocument
{
    private const string CrossFileInput = "rust-cross-file-forwarded-input";
    private readonly Dictionary<int, Origin> forwardedOrigins = [];

    internal sealed record ForwardedInput(RustSite Parameter, RustEvidence Source, PathStep[] Steps, SourceMatch Caller, SourceMatch Argument);

    internal IEnumerable<ForwardedInput> CrossFileInputs(HashSet<RustDocument> available)
    {
        IndexFlow();
        if (sourceNodes.Count == 0) yield break;
        foreach (int n in calls)
        {
            var call = Site(n);
            if (call.Arguments.Length == 0 || !Admitted(n) || Available(n).State != "always" || Reachable(n).State == "unreachable") continue;
            if (CallDefinition(call) is not {} target || target.Document == this || !available.Contains(target.Document)) continue;
            if (!target.Document.AcceptsForwarding(target.Node)) continue;
            var parameters = target.Document.Children(target.Document.Field(target.Node, "parameters"))
                .Where(p => target.Document.Kind(p) == "parameter").ToArray();
            if (parameters.Length != call.Arguments.Length) continue;
            for (int i = 0; i < parameters.Length; i++)
            {
                int parameter = target.Document.Field(parameters[i], "pattern");
                if (target.Document.Kind(parameter) != "identifier") continue;
                var origins = Origins(call.Arg(i), 0).Where(origin => origin.Source.Context.Availability.State == "always" &&
                    origin.Source.Context.Reachability.State != "unreachable" && origin.Control == null).Take(2).ToArray();
                if (origins is not [var origin]) continue;
                yield return new(new(target.Document, parameter), origin.Source, origin.Steps, Match(n), Match(call.Arg(i)));
            }
        }
    }

    private bool AcceptsForwarding(int function) => Available(function).State == "always" &&
        observations.Values.Any(o => o.Evidence.Kind == "sink" && Function(o.Node) == function);

    internal void AttachInput(ForwardedInput transfer)
    {
        int parameter = transfer.Parameter.Node;
        if (observations.Values.Any(o => o.Evidence.Kind == "source" && o.Operands.TryGetValue("parameter", out int n) && n == parameter)) return;
        AddEvidence(parameter, CrossFileInput, "source", transfer.Source.Capability,
            Operands(("parameter", parameter)), ["CWE-20"], ["rust", "external-input", "bound-source-call"],
            transfer.Source.Confidence, RustEngine, 1, [transfer.Source.Id],
            new() { ["controller_call"] = transfer.Caller, ["forwarded_argument"] = transfer.Argument });
        sourceNodes = null!;
        forwardedOrigins[parameter] = new(transfer.Source, [.. transfer.Steps,
            new("alias", transfer.Caller.Location, null, Text(parameter))]);
    }
}
