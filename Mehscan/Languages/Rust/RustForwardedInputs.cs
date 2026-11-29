namespace Mehscan;

internal sealed partial class RustDocument
{
    private void CollectForwardedFileInputs()
    {
        if (!observations.Keys.Any(key => key.Rule == "rust-file-content-input")) return;
        var databaseFunctions = observations.Values.Where(o => o.Evidence is { Kind: "sink", Capability: "database_query" })
            .Select(o => Function(o.Node)).Where(n => n >= 0).ToHashSet();
        if (databaseFunctions.Count == 0) return;

        var uses = calls.Select(Site).Where(c => c.Receiver < 0).Select(c => (Call: c, Target: FindFunction(c)))
            .Where(entry => databaseFunctions.Contains(entry.Target)).ToLookup(entry => entry.Target, entry => entry.Call);
        foreach (var functionCalls in uses)
        {
            int function = functionCalls.Key;
            if (tree.Children(function).Any(child => Kind(child) == "visibility_modifier") ||
                functionCalls.Take(2).ToArray() is not [var call] || Available(call.Node).State != "always") continue;
            var parameters = Children(Field(function, "parameters")).Where(p => Kind(p) == "parameter").ToArray();
            if (parameters.Length != call.Arguments.Length) continue;
            for (int slot = 0; slot < parameters.Length; slot++)
            {
                int parameter = Field(parameters[slot], "pattern");
                if (Kind(parameter) != "identifier" || FileInputFor(call.Arg(slot), 0) is not {} input) continue;
                AddEvidence(parameter, "rust-forwarded-external-input", "source", "external_input",
                    Operands(("parameter", parameter), ("controller_call", call.Node)), ["CWE-20"],
                    ["rust", "external-input", "forwarded-parameter"], "medium", RustEngine, 1, [input.Id]);
            }
        }
    }

    private RustEvidence? FileInputFor(int expression, int depth)
    {
        if (depth >= FlowDepth) return null;
        int n = Unwrap(expression);
        if (!Admitted(n)) return null;
        if (observations.TryGetValue(("rust-file-content-input", n), out var source)) return source.Evidence;
        if (Kind(n) == "identifier" && Lookup(n, Text(n)) is { Value: >= 0 } binding && Stable(binding, n))
            return FileInputFor(binding.Value, depth + 1);
        var call = Site(n);
        return call.Receiver >= 0 && IsValueMethod(call.Method) ? FileInputFor(call.Receiver, depth + 1) : null;
    }
}
