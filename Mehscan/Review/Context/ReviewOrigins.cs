using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class ReviewNameIndex
    {
        private static readonly string[] WriterCalls = [".update(", ".create(", ".save(", ".set("];
        private readonly List<(FileIndex File, int Line)> writerLines = [];

        [GeneratedRegex(@"[A-Za-z0-9_.]+", RegexOptions.CultureInvariant)]
        private static partial Regex MemberExpressions();

        internal static SortedSet<string> EvidenceMemberFields(JsonObject[] evidence)
        {
            var fields = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var item in evidence)
            {
                var captures = (item["captures"] as JsonObject ?? []).Select(p => Str(p.Value?["text"]));
                var references = (item["context"]?["literals"] as JsonObject ?? []).SelectMany(p => Words(p.Value!, "references"));
                foreach (var text in captures.Concat(references).OfType<string>())
                    foreach (Match expression in MemberExpressions().Matches(text))
                    {
                        string value = expression.Value;
                        int dot = value.LastIndexOf('.');
                        if (dot >= 0 && value.Length - dot - 1 is >= 2 and <= 80) fields.Add(value[(dot + 1)..]);
                    }
            }
            return fields;
        }

        private static SortedSet<string> OriginFields(JsonObject[] evidence, List<JsonObject> facts, bool path)
        {
            var fields = path ? EvidenceMemberFields(evidence) : new SortedSet<string>(StringComparer.Ordinal);
            if (fields.Count == 0)
                foreach (var fact in facts.Where(f => Str(f["role"]) is "source_context" or "sink_context"))
                    foreach (var span in Str(fact["excerpt"])!.Split("${").Skip(1))
                    {
                        string expression = span.Split('}', 2)[0].TrimEnd();
                        if (!expression.EndsWith(')') && Names().Matches(expression).LastOrDefault()?.Value is { Length: >= 2 and <= 80 } name)
                            fields.Add(name);
                    }
            return fields;
        }

        private bool OriginFacts(List<JsonObject> facts, JsonObject[] evidence, FileIndex[] docs, bool path, HashSet<string> primary)
        {
            bool Covered(Location loc) => facts.Any(f => EvidencePath(f) == loc.Path &&
                Num(f["location"]!["start"]!["byte_offset"]) <= (ulong)loc.Start.ByteOffset && Num(f["location"]!["end"]!["byte_offset"]) >= (ulong)loc.End.ByteOffset);
            void Add(string role, string symbol, SourceMatch slice, string excerpt, string provenance) =>
                facts.Add(NeighborhoodFact(role, symbol, JsonSerializer.SerializeToNode(slice.Location, OutputContext.Default.Location)!, excerpt, "textual", provenance));
            bool limited = false;
            if (writerLines.Count > 0)
            {
                var fields = OriginFields(evidence, facts, path);
                if (jsImports != null && facts.Any(f => Str(f["excerpt"])!.Contains("eval(")))
                {
                    var words = facts.SelectMany(f => Names().Matches(Str(f["excerpt"])!).Select(m => m.Value)).ToHashSet(StringComparer.Ordinal);
                    fields.UnionWith(new[] { "username", "comment", "description", "content", "title", "name" }.Where(words.Contains));
                }
                int found = 0;
                foreach (var (file, lineIndex) in writerLines)
                {
                    if (fields.Count == 0) break;
                    string line = file.Lines[lineIndex];
                    var tokens = Names().Matches(line).Select(m => m.Value.TrimStart('$')).ToHashSet(StringComparer.Ordinal);
                    if (fields.FirstOrDefault(tokens.Contains) is not { } field) continue;
                    if (Encoding.UTF8.GetByteCount(line) > 4096) { limited = true; continue; }
                    int first = Math.Max(0, lineIndex - 8), last = lineIndex + 8;
                    for (int i = lineIndex; i >= Math.Max(0, lineIndex - 63); i--)
                    {
                        string signature = file.Lines[i].TrimStart();
                        if (!(Modifiers.Any(m => signature.StartsWith(m, StringComparison.Ordinal)) && signature.Contains('(') && signature.Contains('{') ||
                            signature.StartsWith("var ", StringComparison.Ordinal) && signature.Contains("=>") ||
                            jsImports != null && (signature.Contains("function ") || signature.StartsWith("func ") || signature.StartsWith("fun ") ||
                                signature.StartsWith("fn ") || signature.StartsWith("def ") || (signature.StartsWith("const ") || signature.StartsWith("let ")) && signature.Contains("=>")))) continue;
                        first = i;
                        last = DefinitionEnd(file.Lines, i, 96);
                        break;
                    }
                    var slice = file.Source.Slice(first + 1, last + 1, out bool cut);
                    limited |= cut;
                    if (!slice.Text.Contains("req.") && !slice.Text.Contains("request.", StringComparison.OrdinalIgnoreCase) &&
                        !slice.Text.Contains("request[", StringComparison.OrdinalIgnoreCase)) continue;
                    if (found++ == 2) { limited = true; break; }
                    if (!Covered(slice.Location))
                        Add("stored_write_origin_context", field, slice, slice.Text, "exact request-backed persistence writer for rendered member field 1");
                }
            }

            if (jsImports != null && !path) return limited;
            bool registered = false;
            foreach (string name in (jsImports == null ? primary.Where(registrations.ContainsKey) : registrations.Keys).Order(StringComparer.Ordinal))
            {
                if (!(definitions.GetValueOrDefault(name)?.Any(d => docs.Contains(d.File) && d.File.Lines[d.Line].Contains(jsImports == null ? "public " : "export ")) ?? false)) continue;
                foreach (var (file, i) in registrations[name])
                {
                    var slice = file.Source.Slice(i + 1, i + 1, out _);
                    if (Covered(slice.Location)) continue;
                    if (registered) return true;
                    string text = file.Source.Preview(slice.Location.Start.ByteOffset, slice.Location.Start.ByteOffset + Encoding.UTF8.GetByteCount(file.Lines[i]));
                    Add("registration_context", name, slice, text, "bounded exact-name framework registration reference, non-flow 1");
                    registered = true;
                }
            }
            return limited;
        }
    }
}
