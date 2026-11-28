using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private sealed record EndpointRoute(string Path, string? Handler, SourceMatch Registration);
        private List<EndpointRoute>? browserRoutes;
        private readonly Dictionary<string, SourceMatch?> browserHandlers = new(StringComparer.Ordinal);

        [GeneratedRegex("""\bfetch\(\s*(['"])(?<path>/[^'"\\\r\n]{1,159})\1""", RegexOptions.CultureInvariant)]
        private static partial Regex FetchRoutes();
        [GeneratedRegex("""(?:\b(?:re_path|path)|\.(?:get|post|put|patch|delete|use))\(\s*(['"])(?<path>[^'"\\\r\n]+)\1\s*,\s*(?:(?:[a-zA-Z_$][\w$]*)\.)*(?<handler>[a-zA-Z_$][\w$]*)""", RegexOptions.CultureInvariant)]
        private static partial Regex RegisteredRoutes();

        private void AddBrowserEndpointFacts(List<JsonObject> facts)
        {
            var endpoints = facts.Where(f => V(f, "role") is "source_context" or "sink_context").SelectMany(f => FetchRoutes().Matches(V(f, "excerpt")))
                .Select(m => m.Groups["path"].Value).ToHashSet(StringComparer.Ordinal);
            if (endpoints.Count == 0) return;
            browserRoutes ??= IndexEndpointRoutes();
            var route = browserRoutes.FirstOrDefault(r => endpoints.Contains("/" + r.Path.TrimStart('/')));
            if (route == null) return;
            static JsonObject Fact(string role, string name, SourceMatch match, string excerpt, string engine) => NeighborhoodFact(role, name,
                JsonSerializer.SerializeToNode(match.Location, OutputContext.Default.Location)!, excerpt, "textual", engine);
            var loc = route.Registration.Location;
            string line = route.Registration.Text.TrimEnd('\n', '\r');
            string registration = sources[loc.Path].Preview(loc.Start.ByteOffset, loc.Start.ByteOffset + Encoding.UTF8.GetByteCount(line));
            facts.Add(Fact("endpoint_registration_context", endpoints.Min(StringComparer.Ordinal)!, route.Registration, registration,
                "exact client/server endpoint literal registration, bounded non-runtime 1"));
            if (route.Handler == null) return;
            if (!browserHandlers.TryGetValue(route.Handler, out var handler))
                browserHandlers[route.Handler] = handler = FindBrowserHandler(route.Handler);
            if (handler != null) facts.Add(Fact("endpoint_handler_context", route.Handler, handler, handler.Text, "exact registered endpoint handler definition, bounded non-runtime 1"));
        }
        private IEnumerable<SourceFile> EndpointFiles() => input.Files.Values.Where(f => (JavaScriptAnalysis.Supports(f.Language) || f.Language == Language.Python) &&
            !Repository.IsNonproduction(f.Relative) && new FileInfo(f.FullPath).Length <= 512 * 1024).OrderBy(f => f.Relative, ChangedSnapshot.PathOrder);
        private SourceText EndpointSource(SourceFile file)
        {
            if (!sources.TryGetValue(file.Relative, out var source)) sources[file.Relative] = source = new(file);
            return source;
        }
        private List<EndpointRoute> IndexEndpointRoutes()
        {
            var routes = new List<EndpointRoute>();
            foreach (var file in EndpointFiles())
            {
                var source = EndpointSource(file);
                if (!source.Bytes.AsSpan().Contains((byte)'(')) continue;
                string[] lines = SourceLines(Encoding.UTF8.GetString(source.Bytes));
                for (int i = 0; i < lines.Length; i++)
                {
                    var match = RegisteredRoutes().Match(lines[i]);
                    if (!match.Success || (lines[i].TrimStart().StartsWith("//") || lines[i].TrimStart().StartsWith('#'))) continue;
                    string handler = match.Groups["handler"].Value;
                    routes.Add(new(match.Groups["path"].Value, handler is "async" or "function" ? null : handler, source.Slice(i + 1, i + 1, out _)));
                }
            }
            return routes;
        }
        private SourceMatch? FindBrowserHandler(string name)
        {
            byte[] needle = Encoding.UTF8.GetBytes(name);
            foreach (var file in EndpointFiles())
            {
                var source = EndpointSource(file);
                if (source.Bytes.AsSpan().IndexOf(needle) < 0) continue;
                var tree = new SyntaxTree(file.Language!.Value, source.Bytes);
                foreach (int node in Enumerable.Range(0, tree[0].Next))
                {
                    string kind = tree.KindName(node);
                    if (kind is not ("function_definition" or "function_declaration" or "variable_declarator" or "method_definition")) continue;
                    int id = tree.Field(node, "name");
                    if (id < 0 || !tree.Text(id).SequenceEqual(needle)) continue;
                    var loc = source.Locate(tree[node].Start, tree[node].End);
                    return source.Slice(loc.Start.Line, Math.Min(loc.End.Line, loc.Start.Line + 47), out _);
                }
            }
            return null;
        }
        private static string? BrowserEndpointQuestion(JsonObject[] items, List<JsonObject> facts)
        {
            var sink = items.FirstOrDefault(e => V(e, "kind") == "sink" && V(e, "capability") == "html_output" && Str(e["context"]?["runtime_environment"]) == "browser");
            if (sink == null || CaptureText(sink, "content")?.Split('.').ElementAtOrDefault(1) is not {} member ||
                facts.FirstOrDefault(f => V(f, "role") == "endpoint_handler_context") is not {} handler) return null;
            string field = string.Concat(member.SkipWhile(c => !char.IsAsciiLetterOrDigit(c) && c != '_').TakeWhile(c => char.IsAsciiLetterOrDigit(c) || c == '_'));
            return field.Length is > 0 and <= 80 ? $"Does the registered \x60{V(handler, "symbol")}\x60 endpoint return attacker-controlled markup in its \x60{field}\x60 response field at runtime, including through any generated file, persistence, or helper it reads before responding?" : null;
        }
    }
}
