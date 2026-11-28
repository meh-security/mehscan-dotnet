using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class RazorStoredModel
    {
        private readonly ReviewJobInputs input;
        private readonly List<Definition> definitions = [];
        private readonly Dictionary<string, SourceText> code = [];
        private sealed record Definition(string Name, bool IsType, SourceText Source, Location Location);

        private void AddDefinition(SourceText source, SyntaxTree tree, int node, string name, bool type)
        {
            int nameNode = tree.Field(node, "name");
            if (nameNode < 0 || name.Length == 0) return;
            var location = source.Locate(tree[nameNode].Start, tree[node].End);
            definitions.Add(new(name, type, source, location));
            code.TryAdd(location.Path, source);
        }

        [GeneratedRegex(@"[A-Za-z_$][A-Za-z0-9_$]*", RegexOptions.CultureInvariant)]
        private static partial Regex Identifiers();
        [GeneratedRegex(@"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", RegexOptions.CultureInvariant)]
        private static partial Regex CallsInAction();

        private static JsonObject RetrievalFact(string role, string name, SourceMatch match, string engine, string? excerpt = null)
        {
            var location = JsonSerializer.SerializeToNode(match.Location, OutputContext.Default.Location)!;
            return NeighborhoodFact(role, name, location, excerpt ?? match.Text, "textual", engine);
        }

        private bool Retrieval(string path, string view, List<JsonObject> output)
        {
            string partial = Path.GetFileNameWithoutExtension(path);
            if (!partial.StartsWith('_') && !path.Contains("/Views/", StringComparison.Ordinal)) return false;
            var views = new Dictionary<string, string> { [path] = view };
            var facts = new List<JsonObject>();
            bool limited = false;
            void Add(JsonObject fact, bool checkCovered = false)
            {
                if (facts.Count >= 8) { limited = true; return; }
                var loc = fact["location"]!;
                if (checkCovered && facts.Any(f => EvidencePath(f) == EvidencePath(fact) &&
                    Num(f["location"]!["start"]!["byte_offset"]) <= Num(loc["start"]!["byte_offset"]) &&
                    Num(f["location"]!["end"]!["byte_offset"]) >= Num(loc["end"]!["byte_offset"]))) return;
                facts.Add(fact);
            }
            SourceMatch Body(Definition def) => def.Source.Slice(def.Location.Start.Line, Math.Min(def.Location.End.Line, def.Location.Start.Line + 39), out _);
            if (partial.StartsWith('_'))
            {
                foreach (var file in input.Files.Values.Where(f => f.Relative.EndsWith(".cshtml", StringComparison.Ordinal))
                    .OrderByDescending(f => f.Relative.EndsWith("/Index.cshtml", StringComparison.Ordinal)).ThenBy(f => f.Relative, ChangedSnapshot.PathOrder))
                {
                    SourceText source;
                    try { source = new(file); }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { continue; }
                    string content = Encoding.UTF8.GetString(source.Bytes);
                    var lines = SourceLines(content);
                    int index = System.Array.FindIndex(lines, line => line.Contains("<partial", StringComparison.Ordinal) &&
                        (line.Contains($"name=\"{partial}\"", StringComparison.Ordinal) || line.Contains($"name='{partial}'", StringComparison.Ordinal)));
                    if (index < 0) continue;
                    views[file.Relative] = content;
                    var match = source.Slice(index + 1, index + 1, out _);
                    Add(RetrievalFact("view_composition_context", partial, match, "exact Razor partial composition, bounded non-flow 1",
                        source.Preview(match.Location.Start.ByteOffset, match.Location.End.ByteOffset - (match.Text.Length - match.Text.TrimEnd('\r', '\n').Length))));
                    break;
                }
            }
            foreach (var (viewPath, content) in views.OrderByDescending(p => p.Key.EndsWith("/Index.cshtml", StringComparison.Ordinal)).ThenBy(p => p.Key, ChangedSnapshot.PathOrder))
            {
                int start = viewPath.IndexOf("/Views/", StringComparison.Ordinal);
                if (start < 0) continue;
                string[] pieces = viewPath[(start + 7)..].Split('/');
                if (pieces.Length < 2 || !pieces[1].EndsWith(".cshtml", StringComparison.Ordinal) || pieces[1].StartsWith('_')) continue;
                string controller = pieces[0], action = pieces[1][..^7];
                string? model = SourceLines(content).Select(l => l.TrimStart().TrimStart('\uFEFF').TrimStart()).FirstOrDefault(l => l.StartsWith("@model ", StringComparison.Ordinal));
                if (model != null)
                    foreach (string name in Identifiers().Matches(model).Select(m => m.Value).Where(v => char.IsAsciiLetterUpper(v[0])).Distinct().Order(StringComparer.Ordinal))
                        if (definitions.FirstOrDefault(d => d.IsType && d.Name == name) is {} type)
                            Add(RetrievalFact("retrieval_model_context", name, Body(type), "bounded exact C# type definition, lexical non-flow 1"), true);
                string suffix = $"/Controllers/{controller}Controller.cs";
                foreach (var def in definitions.Where(d => !d.IsType && d.Name == action && d.Location.Path.EndsWith(suffix, StringComparison.Ordinal)))
                {
                    var body = Body(def);
                    Add(RetrievalFact("view_action_context", controller + "Controller." + action, body, "Razor view convention to exact controller action, bounded non-flow 1"));
                    foreach (string name in CallsInAction().Matches(body.Text).Select(m => m.Groups[1].Value)
                        .Where(s => s != "View" && s != action && s.Length > 3).Distinct().Order(StringComparer.Ordinal))
                        foreach (var helper in definitions.Where(d => !d.IsType && d.Name == name).Take(2))
                            Add(RetrievalFact("retrieval_helper_context", name, Body(helper), "bounded exact C# helper definition, lexical non-flow 1"), true);
                }
            }
            if (facts.Any(f => Str(f["role"]) == "retrieval_model_context" && Str(f["excerpt"]) is {} text && text.Contains("virtual") && text.Contains("IList<")))
            {
                foreach (var file in input.Files.Values.Where(f => f.Language == Language.Csharp).OrderBy(f => f.Relative, ChangedSnapshot.PathOrder))
                {
                    if (!code.TryGetValue(file.Relative, out var source))
                    {
                        try { source = new(file); }
                        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { continue; }
                    }
                    string[] lines = SourceLines(Encoding.UTF8.GetString(source.Bytes));
                    for (int n = 0; n < lines.Length; n++)
                        if (lines[n].Contains("UseLazyLoadingProxies(", StringComparison.Ordinal))
                            Add(RetrievalFact("retrieval_configuration_context", "UseLazyLoadingProxies", source.Slice(Math.Max(1,n-1), n+3, out _),
                                "exact EF lazy-loading repository configuration, bounded context 1"));
                }
            }
            output.AddRange(facts);
            return limited;
        }
    }
}
