using AstGrep;

namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private const int MaxDepth = 8;
    private ILookup<int, KotlinEvidence>? sources;
    private sealed record PathOrigin(KotlinEvidence Evidence, PathStep[] Steps, string[]? Uncertainties = null);

    internal static string? RelationshipInputRole(string capability, string ruleId) => capability switch
    {
        "filesystem_read" or "filesystem_write" => "path",
        "process_execution" => "command",
        "database_query" => "query",
        "outbound_network_request" when ruleId != "kotlin-webclient-uri" => "endpoint",
        "redirect" => "location",
        "html_output" => "content",
        _ => null
    };

    private List<DirectPath> CollectPaths()
    {
        sources = observations.Values.Where(o => o.Item.Kind == "source" && o.Item.Context.Reachability.State == "reachable" &&
            o.Item.RuleId is "kotlin-ktor-query-source" or "kotlin-ktor-path-source" or "kotlin-ktor-body-source")
            .ToLookup(o => o.Node, o => o.Item);
        List<DirectPath> paths = [];
        var emitted = new HashSet<(string Source, string Sink)>();
        var operations = storedWrites?.Count > 0 ? observations.Values.ToArray().AsEnumerable() : observations.Values;
        foreach (var sink in operations)
        {
            if (sink.Item.Kind != "sink" || sink.Item.Context.Reachability.State != "reachable") continue;
            string? role = RelationshipInputRole(sink.Item.Capability, sink.Item.RuleId);
            if (role == null) continue;
            bool initial = !sink.Operands.TryGetValue(role, out int operand) && sink.Operands.TryGetValue("initial_endpoint", out operand);
            if (!initial && !sink.Operands.ContainsKey(role)) continue;
            if (sink.Item.RuleId == "kotlin-ktor-client-request" && sink.Operands.ContainsKey("builder")) continue;
            foreach (var relation in RuleCatalog.Relations.Value[sink.Item.Capability])
            {
                if (!relation.Inputs.Contains(role)) continue;
                bool file = sink.Item.RuleId is "kotlin-file-read" or "kotlin-file-write";
                bool open = sink.Item.RuleId is FilesystemRead or FilesystemWrite;
                if (role == "path" && (open ? sink.Item.Tags.Contains("filesystem-mode:unresolved") :
                    !Is(operand, file ? "java.io.File" : "java.nio.file.Path"))) continue;
                foreach (var trace in Origins(operand, role, 0))
                {
                    var origin = trace.Evidence;
                    if (!relation.Sources.Contains(origin.Capability) ||
                        !emitted.Add((origin.Id, sink.Item.Id))) continue;
                    paths.Add(new("kotlin-path-" + origin.Id + "-" + sink.Item.Id, origin.Id, sink.Item.Id,
                        sink.Item.Capability, relation.Cwes, "propagated",
                        [new("source", origin.Location, origin.Id, origin.Captures.GetValueOrDefault("parameter")?.Text),
                         .. trace.Steps,
                         new("sink", sink.Item.Location, sink.Item.Id, Text(operand))],
                        initial ? [.. trace.Uncertainties ?? [], "Input reaches the initial request URL; configured client rewrites and final destination remain unresolved."] : trace.Uncertainties,
                        new("mehscan bounded Kotlin MVC scalar flow 1", MaxDepth)));
                }
            }
        }
        return paths;
    }

    private IEnumerable<PathOrigin> Origins(int n, string role, int depth)
    {
        if (depth >= MaxDepth || !Valid(n)) yield break;
        if (role == "content" && StoredOrigin(n) is {} stored)
        {
            yield return stored;
            yield break;
        }
        if (sources != null)
            foreach (var origin in sources[n]) yield return new(origin, []);
        if (Lookup(n) is { Member: false, Mutable: false } binding &&
            Callable(binding.Declaration) == Callable(n) && !Changed(binding, n))
        {
            if (parameters.TryGetValue(binding.Name, out var param)) yield return new(param, []);
            if (binding.Value >= 0)
                foreach (var origin in Origins(binding.Value, role, depth + 1)) yield return origin;
            yield break;
        }

        if (ReadCall(n) is {} call && ResolveFunction(n, call) is { ArgumentSlots: {} slots } function)
        {
            foreach (int slot in slots)
            foreach (var origin in Origins(call.Arguments[slot], role, depth + 1))
                yield return origin with { Steps = [.. origin.Steps,
                    new("assignment", Locate(n), null, call.Method),
                    new("alias", function.Location, null, call.Method)] };
            yield break;
        }

        IEnumerable<int> operands = Kind(n) switch
        {
            "parenthesized_expression" or "interpolated_expression" => Named(n).Take(1),
            "as_expression" when role == "endpoint" && Is(n, "javax.net.ssl.HttpsURLConnection") => Named(n).Take(1),
            "postfix_expression" when Text(n).EndsWith("!!", StringComparison.Ordinal) => Named(n).Take(1),
            "string_literal" => Named(n).Where(c => Kind(c) is "interpolated_identifier" or "interpolated_expression"),
            "additive_expression" when tree.Children(n).Any(c => Text(c) == "+") => Named(n),
            "elvis_expression" => Elvis(n),
            "call_expression" => Wrappers(n, role),
            _ => []
        };
        foreach (int operand in operands)
        foreach (var origin in Origins(operand, role, depth + 1)) yield return origin;
    }

    private IEnumerable<int> Elvis(int node)
    {
        int[] sides = Named(node).ToArray();
        if (sides.Length != 2) return [];
        var left = Literal(sides[0]);
        return left.State != "known" ? sides : left.Value is NullLiteral ? [sides[1]] : [sides[0]];
    }

    private IEnumerable<int> Wrappers(int site, string role)
    {
        if (ReadCall(site) is not { NamedArguments: false } call) return [];
        int callee = Named(site).FirstOrDefault(-1);
        if (role is "path" or "root")
        {
            if (Exact(Text(callee), "java.io.File", site) ||
                call.Method == "of" && Static(call.Receiver, "java.nio.file.Path", site) ||
                call.Method == "get" && Static(call.Receiver, "java.nio.file.Paths", site))
                return call.Arguments;
            if (Is(call.Receiver, "java.nio.file.Path"))
                return call.Method switch
                {
                    "resolve" or "resolveSibling" => [call.Receiver, .. call.Arguments.Take(1)],
                    "normalize" or "toAbsolutePath" => [call.Receiver],
                    _ => []
                };
        }
        if (role is "url" or "endpoint" or "location" or "destination")
        {
            if (Exact(Text(callee), "java.net.URI", site) || Exact(Text(callee), "java.net.URL", site) && call.Arguments.Length == 1 ||
                call.Method == "create" && Static(call.Receiver, "java.net.URI", site))
                return call.Arguments.Take(1);
            if (call.Method == "toURL" && Is(call.Receiver, "java.net.URI") ||
                call.Method == "openConnection" && Is(call.Receiver, "java.net.URL")) return [call.Receiver];
        }
        return [];
    }
}
