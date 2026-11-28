using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class ReviewNameIndex
    {
        private sealed record FileIndex(string Path, SourceText Source, string Text, string[] Lines);
        private sealed record Definition(FileIndex File, string Name, int Line, int End);
        private readonly Dictionary<string, List<Definition>> definitions = [];
        private readonly Dictionary<string, List<(FileIndex File, int Line)>> uses = [];
        private readonly Dictionary<string, FileIndex> files = [];
        private readonly Dictionary<string, List<(FileIndex File, int Line)>> registrations = [];
        private static readonly string[] RouteCalls = [".get(", ".post(", ".put(", ".patch(", ".delete(", ".use(", "mapget(", "mappost(", "mapput(", "mapdelete(", "addroute(", "route("];
        private readonly Dictionary<(string File, string Name), (string? Static, string? Instance)> receivers = [];

        private readonly JavaScriptImports? jsImports;
        private readonly Dictionary<(string Path, string Symbol), HashSet<string>> jsDefinitions = [];

        internal ReviewNameIndex(ReviewJobInputs input, bool javascript = false)
        {
            this.input = input;
            if (javascript) jsImports = new(input.Files.Values);
            foreach (var file in input.Files.Values.Where(f => javascript ? f.Language != null || VueSfc.Supports(f.Relative) : f.Language == Language.Csharp).OrderBy(f => f.Relative, ChangedSnapshot.PathOrder))
            {
                if (IsReviewMaterial(file.Relative) || Repository.IsNonproduction(file.Relative)) continue;
                SourceText source;
                try { if (new FileInfo(file.FullPath).Length > 512 * 1024) continue; source = new(file); }
                catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException) { continue; }
                string text = Encoding.UTF8.GetString(source.Bytes);
                var doc = new FileIndex(file.Relative, source, text, SourceLines(text));
                bool names = !javascript || JavaScriptAnalysis.Supports(file.Language);
                if (names) files.Add(file.Relative, doc);
                var wanted = new HashSet<string>();
                for (int i = 0; i < doc.Lines.Length; i++)
                {
                    string line = doc.Lines[i];
                    if (WriterCalls.Any(marker => line.Contains(marker, StringComparison.OrdinalIgnoreCase)))
                        writerLines.Add((doc, i));
                    if (!names) continue;
                    wanted.Clear(); References(line, wanted);
                    foreach (string name in wanted)
                    {
                        if (!uses.TryGetValue(name, out var locations)) uses[name] = locations = [];
                        if (locations.Count < 24) locations.Add((doc, i));
                    }
                    if (RouteCalls.Any(marker => line.Contains(marker, StringComparison.OrdinalIgnoreCase)) && QuotedValues(line).Any(value => value.Length > 1 && value[0] == '/'))
                    {
                        foreach (string token in Names().Matches(line).Select(m => m.Value).Where(Helpful).Distinct())
                        {
                            if (!registrations.TryGetValue(token, out var routes)) registrations[token] = routes = [];
                            routes.Add((doc, i));
                        }
                    }
                    if (Declaration(line) is not { } declared || !DeclaredHere(line, declared)) continue;
                    if (!definitions.TryGetValue(declared, out var entries)) definitions[declared] = entries = [];
                    entries.Add(new(doc, declared, i, DefinitionEnd(doc.Lines, i, 64)));
                }
            }
        }

        private static (string? Static, string? Instance) ReceiverTypes(FileIndex file, string name)
        {
            var observed = new HashSet<string>();
            string suffix = "." + name + "(";
            for (int i = file.Text.IndexOf(suffix, StringComparison.Ordinal); i >= 0; i = file.Text.IndexOf(suffix, i + suffix.Length, StringComparison.Ordinal))
            {
                int first = i;
                while (first > 0 && (char.IsAsciiLetterOrDigit(file.Text[first - 1]) || file.Text[first - 1] == '_')) first--;
                if (first < i) observed.Add(file.Text[first..i]);
            }
            if (observed.Count != 1) return default;
            string receiver = observed.Single();
            bool IsTypeDeclaration(string line) => new[] { "class ", "struct ", "record ", "interface " }.Any(p => line.Contains(p + receiver, StringComparison.Ordinal));
            string? qualifier = char.IsUpper(receiver[0]) && !file.Lines.Any(IsTypeDeclaration) ? receiver : null;
            var types = new HashSet<string>();
            foreach (string line in file.Lines)
            {
                if (line.TrimStart().StartsWith("//", StringComparison.Ordinal)) continue;
                int at = line.IndexOf(receiver, StringComparison.Ordinal);
                if (at <= 0 || !char.IsWhiteSpace(line[at - 1])) continue;
                string prefix = line[..at], after = line[(at + receiver.Length)..].TrimStart();
                if (prefix.Contains('=') || prefix.Contains('(') || after.Length == 0 || after[0] is not (';' or '=' or ',' or ')')) continue;
                string? type = prefix.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).LastOrDefault()?.Split('.')[^1];
                if (!string.IsNullOrEmpty(type) && char.IsUpper(type[0])) types.Add(type);
            }
            return (qualifier, types.Count == 1 ? types.Single() : null);
        }
        private static bool IsJsImport(string line)
        {
            string s = line.TrimStart();
            return s.StartsWith("import ") || s.StartsWith("export ") && s.Contains(" from ") ||
                s.StartsWith("require(") || line.Contains(" require(") || line.Contains("import(");
        }

        private static string? Namespace(FileIndex f) => f.Lines.Select(s => s.Trim().TrimStart('\uFEFF')).FirstOrDefault(s => s.StartsWith("namespace ", StringComparison.Ordinal))?[10..].TrimEnd(' ', '{', ';');
        private bool Owns(FileIndex file, Definition d)
        {
            if (d.File == file) return true;
            var key = (file.Path, d.Name);
            if (jsImports != null)
            {
                if (!jsDefinitions.TryGetValue(key, out var imported))
                {
                    imported = [];
                    foreach (string line in file.Lines.Where(IsJsImport))
                    {
                        var names = Names().Matches(line).Select(m => m.Value).ToArray();
                        bool matches = names.Select((name, i) => name == d.Name && (i + 1 == names.Length || names[i + 1] != "as")).Any(m => m);
                        if (!matches && line.TrimStart().StartsWith("import * as ", StringComparison.Ordinal) && names.Length >= 3)
                            matches = JobRenderer.MentionsIdentifier(file.Text, names[2] + "." + d.Name);
                        if (!matches && line.Contains("require(", StringComparison.Ordinal) && line.IndexOf('=') is > 0 and var assign)
                        {
                            string? receiver = Names().Matches(line[..assign]).LastOrDefault()?.Value;
                            matches = receiver != null && JobRenderer.MentionsIdentifier(file.Text, receiver + "." + d.Name);
                            foreach (var constructorName in Names().Matches(line[..assign]).Select(m => m.Value).Where(n => char.IsAsciiLetterUpper(n[0])))
                            {
                                var creation = file.Lines.Select(l => l.Split('=', 2)).FirstOrDefault(parts => parts.Length == 2 && parts[1].Contains("new " + constructorName + "("));
                                string? instance = creation == null ? null : Names().Matches(creation[0]).LastOrDefault()?.Value;
                                matches |= instance != null && JobRenderer.MentionsIdentifier(file.Text, instance + "." + d.Name);
                            }
                        }
                        if (matches)
                            foreach (string module in QuotedValues(line).Take(1))
                                foreach (string candidate in jsImports.Candidates(file.Path, module))
                                    if (JobRenderer.ResolveFrontendFile(candidate, input.Files) is {} resolved) imported.Add(resolved);
                    }
                    jsDefinitions[key] = imported;
                }
                return imported.Contains(d.File.Path);
            }
            if (!receivers.TryGetValue(key, out var type)) receivers.Add(key, type = ReceiverTypes(file, d.Name));
            string? ns = Namespace(d.File);
            if (type.Static != null && ns != null && (Namespace(file) == ns || file.Lines.Any(l => l.Trim().TrimStart('\uFEFF') == $"using {ns};")) &&
                d.File.Lines.Take(d.Line).Any(l => new[] { "class ", "struct ", "record ", "interface " }.Any(k => l.Contains(k + type.Static, StringComparison.Ordinal)))) return true;
            return type.Instance != null && new[] { "class ", "record ", "struct " }.Any(k => d.File.Text.Contains(k + type.Instance, StringComparison.Ordinal)) &&
                (ns == null || file.Text.Contains($"using {ns};") || file.Text.Contains($"{ns}.{type.Instance}") || file.Text.Contains($"namespace {ns}"));
        }

        private static bool HelperSignature(string name, string signature, string compact) =>
            name.ToLowerInvariant() is not ("model" or "options" or "order") && (compact.Contains(name + "(") || compact.Contains("this." + name + "=") ||
                new[] { "var", "let", "const" }.Any(s => compact.Contains(s + name + "=")) ||
                new[] { "class ", "struct ", "interface ", "record " }.Any(s => (" " + signature.TrimStart()).Contains(" " + s)));

        internal bool FrontendDefinitions(List<JsonObject> context, List<JsonObject> added)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            var docs = context.Select(EvidencePath).Distinct().Select(p => files.GetValueOrDefault(p)).OfType<FileIndex>().ToArray();
            foreach (var fact in context) References(Str(fact["excerpt"])!, names);
            foreach (string name in names.OrderByDescending(Priority).ThenBy(n => n, StringComparer.Ordinal))
            {
                foreach (var d in (definitions.GetValueOrDefault(name) ?? []).Where(d => docs.Any(f => Owns(f, d))).Take(2))
                {
                    string signature = d.File.Lines[d.Line];
                    if (!HelperSignature(name, signature, string.Concat(signature.Where(c => !char.IsWhiteSpace(c))))) continue;
                    var full = d.File.Source.Slice(d.Line + 1, d.End + 1, out _);
                    if (context.Concat(added).Any(f => EvidencePath(f) == d.File.Path &&
                        Num(f["location"]!["start"]!["byte_offset"]) <= (ulong)full.Location.Start.ByteOffset &&
                        Num(f["location"]!["end"]!["byte_offset"]) >= (ulong)full.Location.End.ByteOffset)) continue;
                    if (added.Count == 2) return true;
                    var slice = d.End - d.Line < 40 ? full : d.File.Source.Slice(d.Line + 1, d.Line + 40, out _);
                    added.Add(NeighborhoodFact("helper_definition_context", name, JsonSerializer.SerializeToNode(slice.Location, OutputContext.Default.Location)!,
                        Redact(name, slice.Text), "textual", "bounded exact helper referenced by observation, lexical non-flow 1"));
                    if (d.End - d.Line >= 40) return true;
                }
            }
            return false;
        }

        internal bool Enrich(List<JsonObject> facts, JsonObject[] evidence, JsonObject[]? steps, string? referenceWindow = null, bool preciseResource = false)
        {
            bool path = steps != null;
            var docs = (steps ?? evidence).Select(EvidencePath).Distinct().Order(ChangedSnapshot.PathOrder).Select(p => files.GetValueOrDefault(p)).OfType<FileIndex>().ToArray();
            if (docs.Length == 0) return false;
            var primary = new HashSet<string>();
            bool limited = HelperFacts(facts, evidence, steps, docs, path, primary, referenceWindow, preciseResource);
            return OriginFacts(facts, evidence, docs, path, primary) || limited;
        }

        private bool HelperFacts(List<JsonObject> facts, JsonObject[] evidence, JsonObject[]? steps, FileIndex[] docs, bool path, HashSet<string> primary, string? referenceWindow, bool preciseResource)
        {
            foreach (var e in evidence)
                if (e["captures"] is JsonObject captures)
                    foreach (var (name, capture) in captures)
                    {
                        string text = Str(capture!["text"])!;
                        References(text, primary);
                        if (!path && (name is "handler" or "callback" or "delegate" || name.StartsWith("related_handler_", StringComparison.Ordinal)) &&
                            Names().Matches(text).Select(m => m.Value).LastOrDefault(Helpful) is { } terminal) primary.Add(terminal);
                    }
            if (steps == null) References(referenceWindow ?? Str(facts[0]["excerpt"])!, primary, policy: true);
            else
            {
                foreach (var step in steps)
                {
                    if (!files.TryGetValue(EvidencePath(step), out var doc)) continue;
                    var loc = step["location"]!.Deserialize(OutputContext.Default.Location)!;
                    References(doc.Source.Preview(loc.Start.ByteOffset, loc.End.ByteOffset, false), primary);
                    for (int i = Math.Min(loc.Start.Line, doc.Lines.Length) - 1; i >= Math.Max(0, loc.Start.Line - 80); i--)
                        if (Declaration(doc.Lines[i]) is { } n && DefinitionEnd(doc.Lines, i, 80) + 1 >= loc.Start.Line) { primary.Add(n); break; }
                }
                foreach (var fact in facts.Where(f => Str(f["role"]) != "framework_context"))
                    References(Str(fact["excerpt"])!, primary, calls: false, policy: true, boundary: true);
                foreach (var e in evidence)
                    if (Names().Matches(Str(e["enclosing_symbol"]) ?? "").Select(m => m.Value).LastOrDefault(Helpful) is { } terminal) primary.Add(terminal);
            }
            var expanded = new HashSet<string>(primary);
            IEnumerable<Definition> Owned(string name) => (definitions.GetValueOrDefault(name) ?? []).Where(d => docs.Any(file => Owns(file, d)));
            foreach (string name in primary.Where(_ => !preciseResource))
                foreach (var d in Owned(name)) References(d.File.Source.Slice(d.Line + 1, d.End + 1, out _).Text, expanded, policy: true);
            bool limited = false;
            bool Covered(Location loc) => facts.Any(f => EvidencePath(f) == loc.Path &&
                Num(f["location"]!["start"]!["byte_offset"]) <= (ulong)loc.Start.ByteOffset && Num(f["location"]!["end"]!["byte_offset"]) >= (ulong)loc.End.ByteOffset);
            void Add(string role, string name, SourceMatch match, string engine, string? excerpt = null, string? id = null)
            {
                var loc = JsonSerializer.SerializeToNode(match.Location, OutputContext.Default.Location)!;
                facts.Add(NeighborhoodFact(role, name, loc, excerpt ?? match.Text, "textual", engine, id));
            }
            int captureCount = 0;
            foreach (var e in evidence)
                foreach (var (key, capture) in e["captures"] as JsonObject ?? [])
                {
                    if (!key.EndsWith("_definition", StringComparison.Ordinal) || capture == null) continue;
                    var loc = capture["location"]!.Deserialize(OutputContext.Default.Location)!;
                    if (!files.TryGetValue(loc.Path, out var file) || key != "helper_definition" && Covered(loc)) continue;
                    if (captureCount == 2) { limited = true; break; }
                    string name = Str(capture["text"])!;
                    var slice = key == "helper_definition" ? file.Source.Match(loc.Start.ByteOffset, loc.End.ByteOffset, false) :
                        file.Source.Slice(Math.Max(1, loc.Start.Line - 1), loc.End.Line + 1, out _);
                    Add("captured_definition_context", name, slice, "exact evidence-captured definition, bounded and non-flow 1", Redact(name, slice.Text), Str(e["id"]));
                    captureCount++;
                }
            void Helpers(HashSet<string> wanted, bool observation, int limit)
            {
                if (wanted.Count == 0) return;
                int start = facts.Count, definitionsAdded = 0;
                foreach (string name in wanted.OrderByDescending(Priority).ThenBy(s => s, StringComparer.Ordinal))
                {
                    if (!observation && definitionsAdded == 6) { limited = true; break; }
                    foreach (var d in Owned(name).Take(2))
                    {
                        string signature = d.File.Lines[d.Line], compact = string.Concat(signature.Where(c => !char.IsWhiteSpace(c)));
                        if (!HelperSignature(name, signature, compact)) continue;
                        var full = d.File.Source.Slice(d.Line + 1, d.End + 1, out _);
                        if (Covered(full.Location)) continue;
                        if (facts.Count - start == limit) { limited = true; return; }
                        var slice = d.End - d.Line < 40 ? full : d.File.Source.Slice(d.Line + 1, d.Line + 40, out _);
                        Add("helper_definition_context", name, slice, observation ? "bounded exact helper referenced by observation, lexical non-flow 1" :
                            "ast-grep outline exact-name helper definition, bounded and non-flow 1", Redact(name, slice.Text));
                        definitionsAdded++;
                        if (d.End - d.Line >= 40) { limited = true; if (observation) return; }
                        if (!observation && definitionsAdded == 6) break;
                    }
                }
                if (observation) return;
                int imports = 0;
                foreach (var file in docs)
                    for (int i = 0; i < file.Lines.Length; i++)
                    {
                        string line = file.Lines[i];
                        if (!(jsImports == null ? line.TrimStart().StartsWith("using ", StringComparison.Ordinal) : IsJsImport(line)) || !Names().Matches(line).Any(m => wanted.Contains(m.Value))) continue;
                        if (imports == 4 || facts.Count - start == limit) { limited = true; return; }
                        var slice = file.Source.Slice(i + 1, i + 1, out _);
                        string module = "import";
                        foreach (char quote in new[] { '\'', '"' })
                        {
                            int end = line.LastIndexOf(quote);
                            if (end < 1) continue;
                            int begin = line.LastIndexOf(quote, end - 1);
                            if (begin < 0 || end == begin + 1) continue;
                            string value = line[(begin + 1)..end];
                            if (!value.Any(char.IsWhiteSpace)) { module = value; break; }
                        }
                        Add("import_context", module, slice, "bounded exact import context 1");
                        imports++;
                    }
                int registered = 0;
                foreach (string name in wanted.Order(StringComparer.Ordinal))
                {
                    if (!registrations.TryGetValue(name, out var matches) ||
                        !facts.Take(start).Any(f => Str(f["symbol"])!.Contains(name)) &&
                        !(definitions.GetValueOrDefault(name)?.Any(d => docs.Contains(d.File) && d.File.Lines[d.Line].Contains(jsImports == null ? "public " : "export ")) ?? false)) continue;
                    foreach (var (file, line) in matches)
                    {
                        if (registered == 2) { limited = true; return; }
                        if (docs.Contains(file)) continue;
                        if (facts.Count - start == limit) { limited = true; return; }
                        var match = file.Source.Slice(line + 1, line + 1, out _);
                        string text = file.Source.Preview(match.Location.Start.ByteOffset, match.Location.Start.ByteOffset + Encoding.UTF8.GetByteCount(file.Lines[line]));
                        Add("registration_context", name, match, "bounded exact-name framework registration reference, non-flow 1", text);
                        registered++;
                    }
                }
            }
            if (!preciseResource) Helpers(primary, !path, path ? 12 : 4);
            int secondStart = facts.Count;
            Helpers(expanded.Except(primary).ToHashSet(), false, 2);
            int secondLimit = path ? 8 : 6;
            limited |= ConfigurationContext(facts, secondStart, Math.Min(2, secondLimit - (facts.Count - secondStart)));
            int useLimit = Math.Min(3, secondLimit - (facts.Count - secondStart)), useCount = 0;
            foreach (string name in expanded.OrderByDescending(Priority).ThenBy(n => n, StringComparer.Ordinal))
            {
                if (!(definitions.GetValueOrDefault(name)?.Any(d => docs.Contains(d.File)) ?? false) || !uses.TryGetValue(name, out var locations)) continue;
                foreach (var (file, line) in locations)
                {
                    if (!docs.Contains(file)) continue;
                    var match = file.Source.Slice(line + 1, line + 1, out _);
                    if (Covered(match.Location)) continue;
                    if (useCount == useLimit) return true;
                    Add("reference_use_context", name, file.Source.Slice(Math.Max(1, line + 1 - 8), match.Location.End.Line + 8, out _),
                        "bounded enclosing candidate-file reference use, lexical non-flow 1");
                    useCount++;
                }
            }
            return limited;
        }
    }
}
