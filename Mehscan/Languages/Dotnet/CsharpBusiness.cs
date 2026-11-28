namespace Mehscan;

internal sealed partial class CsharpDocument
{
    public const string StateTransition = "csharp-client-controlled-state-transition-review";

    public void CollectStateTransitions()
    {
        Dictionary<string, DotnetEvidence>? handlers = null;
        foreach (var entry in Evidence)
            if (entry.RuleId == "csharp-http-entrypoint" && entry.Captures?.GetValueOrDefault("handler") is {} handler)
                (handlers ??= new(StringComparer.Ordinal))[handler.Text] = entry;
        if (handlers == null) return;
        foreach (int method in methods)
        {
            if (!handlers.TryGetValue(Name(method), out var entry)) continue;
            var parameters = Parameters(method).Where(RequestModel).Select(Name).ToHashSet(StringComparer.Ordinal);
            if (parameters.Count == 0) continue;
            for (int n = method + 1; n < tree[method].Next; n++)
            {
                if (Kind(n) == "assignment_expression")
                {
                    int left = tree.Field(n, "left");
                    if (Kind(left) != "member_access_expression" || Name(left).ToLowerInvariant() is not ("state" or "status")) continue;
                    int next = RequestedField(tree.Field(n, "right"), parameters);
                    if (next < 0) continue;
                    string receiver = Text(tree.Field(left, "expression")).Trim();
                    int save = Persistence(n, method, receiver);
                    if (save >= 0) AddTransition(n, next, entry, left, save, null);
                }
                else if (Kind(n) == "invocation_expression")
                {
                    string helper = Terminal(Compact(Text(tree.Field(n, "function"))));
                    if (!TransitionHelper(helper)) continue;
                    foreach (int arg in Named(tree.Field(n, "arguments")))
                    {
                        int expression = Kind(arg) == "argument" ? Named(arg).FirstOrDefault(arg) : arg;
                        int next = RequestedField(expression, parameters);
                        if (next < 0) continue;
                        AddTransition(n, next, entry, -1, -1, helper);
                        break;
                    }
                }
            }
        }
    }

    private bool RequestModel(int node)
    {
        string name = Name(node).ToLowerInvariant(), type = Compact(Text(tree.Field(node, "type"))).TrimEnd('?').ToLowerInvariant();
        return name is "request" or "command" or "input" or "model" or "dto" || type.EndsWith("request", StringComparison.Ordinal) ||
            type.EndsWith("command", StringComparison.Ordinal) || type.EndsWith("input", StringComparison.Ordinal) || type.EndsWith("dto", StringComparison.Ordinal);
    }

    private int RequestedField(int expression, HashSet<string> parameters)
    {
        if (expression < 0) return -1;
        for (int n = expression; n < tree[expression].Next; n++)
            if (Kind(n) == "member_access_expression" && parameters.Contains(Text(tree.Field(n, "expression")).Trim()) &&
                Name(n).ToLowerInvariant() is "state" or "status" or "targetstate" or "targetstatus" or "nextstate" or "nextstatus") return n;
        return -1;
    }

    private static bool TransitionHelper(string name)
    {
        if (name.EndsWith("Async", StringComparison.Ordinal)) name = name[..^5];
        string lower = name.ToLowerInvariant();
        return lower.Contains("transition") || lower.Contains("advance") ||
            lower is "changestate" or "changestatus" or "setstate" or "setstatus" or "updatestate" or "updatestatus";
    }

    private int Persistence(int operation, int method, string receiver)
    {
        for (int n = tree[operation].Next; n < tree[method].Next; n++)
        {
            if (Kind(n) != "invocation_expression" || tree[n].Start <= tree[operation].End) continue;
            string function = Compact(Text(tree.Field(n, "function"))).ToLowerInvariant();
            if (!(function.Contains("db") || function.Contains("context") || function.Contains("repo") || function.Contains("unitofwork"))) continue;
            if (function.EndsWith(".savechanges", StringComparison.Ordinal) || function.EndsWith(".savechangesasync", StringComparison.Ordinal)) return n;
            string call = Compact(Text(n));
            if (call.Contains(".Update(" + receiver) || call.Contains(".UpdateAsync(" + receiver) ||
                call.Contains(".Save(" + receiver) || call.Contains(".SaveAsync(" + receiver)) return n;
        }
        return -1;
    }

    private void AddTransition(int operation, int next, DotnetEvidence entry, int left, int persistence, string? helper)
    {
        var item = AddObservation(operation, operation, StateTransition, "sensitive_operation", "resource_access", "transition_effect", ["CWE-841"],
            ["aspnet-core", "business-logic", "state-transition", "client-controlled-next-state", "review-invariant:state-transition-enforcement",
                "recommendation:review-then-fix-application"], "mehscan csharp bounded business policy 1", related: [entry.Id], includeLiteral: false);
        var captures = item.Captures!;
        captures.Add("next_state", Capture(next));
        captures.Add("request_field", Capture(tree.Field(next, "name")));
        captures.Add("state_resource", entry.Captures!["route"]);
        if (helper != null) captures.Add("transition_helper", new(helper, item.Location));
        else
        {
            captures.Add("state_field", Capture(left));
            captures.Add("persistence_effect", Capture(persistence));
        }
        Evidence[^1] = item with { EnclosingSymbol = entry.Captures["handler"].Text };
    }
}
