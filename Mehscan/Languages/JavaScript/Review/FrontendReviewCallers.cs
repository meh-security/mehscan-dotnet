using AstGrep;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private sealed record FunctionInfo(FrontendFile File, int Node, string Name, string?[] Parameters);
        private sealed record Forwarded(FunctionInfo Function, int Slot, int[] Bridges);
        private readonly Dictionary<(string Path, int Offset, string Operand), (List<JsonObject> Facts, bool Cut)> callerExamples = [];

        private bool AddCallerExamples(List<JsonObject> facts, JsonObject item)
        {
            string? role = V(item, "capability") switch
            {
                "outbound_network_request" => "endpoint", "database_query" => "query", "filesystem_read" or "filesystem_write" => "path",
                "process_execution" => "command", _ => null
            };
            if (role == null || CaptureText(item, role)?.Trim() is not { Length: > 0 } operand || !JsIdentifier(operand)) return false;
            string path = EvidencePath(item);
            if (!JavaScriptAnalysis.Supports(input.Files[path].Language)) return false;
            int offset = (int)Num(item["location"]!["start"]!["byte_offset"])!;
            if (!callerExamples.TryGetValue((path, offset, operand), out var examples))
                callerExamples[(path, offset, operand)] = examples = FindCallerExamples(path, offset, operand);
            foreach (var example in examples.Facts)
            {
                var loc = example["location"]!.Deserialize(OutputContext.Default.Location)!;
                if (!facts.Any(f => EvidencePath(f) == loc.Path && Num(f["location"]!["start"]!["byte_offset"]) <= (ulong)loc.Start.ByteOffset &&
                    Num(f["location"]!["end"]!["byte_offset"]) >= (ulong)loc.End.ByteOffset)) facts.Add((JsonObject)example.DeepClone());
            }
            return examples.Cut;
        }

        internal static bool JsIdentifier(string name) => name.Length > 0 && (char.IsAsciiLetter(name[0]) || name[0] is '_' or '$') &&
            name.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '$');
        private const string CallerEngine = "bounded resolved incoming caller and observed parameter position; example only, not taint, execution, complete caller coverage or authorization proof 1";
        private static JsonObject CallerFact(string role, string symbol, SourceMatch match, string resolution, string engine) =>
            NeighborhoodFact(role, symbol, JsonSerializer.SerializeToNode(match.Location, OutputContext.Default.Location)!, match.Text, resolution, engine);

        private (List<JsonObject>, bool) FindCallerExamples(string path, int offset, string operand)
        {
            var doc = FrontendDocument(input.Files[path]);
            if (doc == null || !doc.CanLinkCalls) return ([], true);
            var owner = doc.OwnerAt(offset);
            if (owner == null || System.Array.IndexOf(owner.Parameters, operand) is var slot && slot < 0 || doc.Rewritten(owner, operand)) return ([], false);
            var states = doc.Forwarders(owner, slot, out bool cut);
            var exports = doc.CallerExports(states);
            if (exports.Count == 0) return ([], cut);
            var needles = exports.Keys.Where(k => k != "default").ToList();
            string stem = Path.GetFileNameWithoutExtension(path);
            if (stem is not ("main" or "index")) needles.Add(stem);
            string? directory = Path.GetDirectoryName(path);
            while (directory != null)
            {
                string manifest = string.IsNullOrEmpty(directory) ? "package.json" : directory + "/package.json";
                if (input.Files.TryGetValue(manifest, out var manifestFile))
                {
                    try
                    {
                        using var json = JsonDocument.Parse(SourceText.ReadBytes(manifestFile));
                        if (json.RootElement.ValueKind == JsonValueKind.Object && json.RootElement.TryGetProperty("name", out var package) &&
                            package.ValueKind == JsonValueKind.String && package.GetString() is {} packageName) { needles.Add(packageName); break; }
                    }
                    catch (Exception e) when (e is IOException or JsonException or InvalidDataException or UnauthorizedAccessException) { }
                }
                directory = Path.GetDirectoryName(directory);
            }
            var results = new List<JsonObject>();
            var bridges = new SortedSet<int>();
            int inspected = 0;
            foreach (var caller in input.Files.Values.OrderBy(f => f.Relative, ChangedSnapshot.PathOrder))
            {
                if (caller.Relative == path || !JavaScriptAnalysis.Supports(caller.Language) || Repository.IsNonproduction(caller.Relative)) continue;
                if (!CallerTextMatches(caller, needles)) continue;
                if (++inspected > 64) { cut = true; break; }
                var consumer = FrontendDocument(caller);
                if (consumer == null || !consumer.Valid(0)) { cut = true; continue; }
                foreach (var (observed, module, name, call, args, commonJs) in consumer.ImportedCallSites())
                {
                    frontendImports ??= new(input.Files.Values);
                    string? modulePath = frontendImports.Candidates(caller.Relative, module, commonJs).Select(c => ResolveFrontendFile(c, input.Files)).FirstOrDefault(p => p != null);
                    if (modulePath == null || ConsumerExport(modulePath, name, path, exports, 0) is not {} state || state.Slot >= args.Length) continue;
                    var row = consumer.Tree[call];
                    var location = consumer.Source.Locate(row.Start, row.End);
                    var slice = consumer.Source.Slice(Math.Max(1, location.Start.Line - 3), location.End.Line + 1, out _);
                    if (slice.Location.End.ByteOffset - slice.Location.Start.ByteOffset > 512) slice = consumer.Source.Match(row.Start, row.End, false);
                    if (slice.Location.End.ByteOffset - slice.Location.Start.ByteOffset > 512) { slice = slice with { Text = "" }; cut = true; }
                    results.Add(CallerFact("caller_context", $"{observed} argument {state.Slot + 1} -> {owner.Name}", slice, "ast", CallerEngine));
                    bridges.UnionWith(state.Bridges);
                    break;
                }
                if (results.Count == 3) { cut = true; break; }
            }
            foreach (int bridge in bridges.Take(3))
                results.Add(CallerFact("caller_bridge_context", "observed local forwarding call; inspect producer and transformations",
                    doc.Source.Match(doc.Tree[bridge].Start, doc.Tree[bridge].End, false), "ast", CallerEngine));
            return (results, cut || bridges.Count > 3);
        }

        private readonly Dictionary<string, byte[]> callerNeedles = new(StringComparer.Ordinal);
        private bool CallerTextMatches(SourceFile caller, List<string> needles)
        {
            if (needles.Count == 0) return false;
            bool imported = false, mentioned = false;
            bool Check(ReadOnlySpan<byte> bytes)
            {
                imported |= bytes.IndexOf("import"u8) >= 0 || bytes.IndexOf("require"u8) >= 0;
                if (!mentioned)
                    foreach (string name in needles)
                    {
                        if (!callerNeedles.TryGetValue(name, out var needle)) callerNeedles[name] = needle = Encoding.UTF8.GetBytes(name);
                        if (bytes.IndexOf(needle) >= 0) { mentioned = true; break; }
                    }
                return imported && mentioned;
            }
            if (sources.TryGetValue(caller.Relative, out var source)) return Check(source.Bytes);
            if (new FileInfo(caller.FullPath).Length <= 512 * 1024)
            {
                sources[caller.Relative] = source = new(caller);
                return Check(source.Bytes);
            }
            // Large inputs can explain incomplete caller coverage without retaining their entire source.
            int overlap = Math.Max(7, needles.Max(name => Encoding.UTF8.GetByteCount(name))) - 1;
            using var stream = File.OpenRead(caller.FullPath);
            var buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(16384 + overlap);
            try
            {
                int carry = 0, read;
                while ((read = stream.Read(buffer.AsSpan(carry, 16384))) > 0)
                {
                    var chunk = buffer.AsSpan(0, carry + read);
                    if (Check(chunk)) return true;
                    carry = Math.Min(overlap, chunk.Length);
                    chunk[^carry..].CopyTo(buffer);
                }
                return false;
            }
            finally { System.Buffers.ArrayPool<byte>.Shared.Return(buffer); }
        }

        private Forwarded? ConsumerExport(string current, string name, string target, Dictionary<string, Forwarded> exports, int depth)
        {
            if (current == target) return exports.GetValueOrDefault(name);
            if (depth > 1 || FrontendDocument(input.Files[current]) is not {} barrel) return null;
            var matches = new List<Forwarded>();
            foreach (var (module, original) in barrel.Reexported(name))
            {
                string? path = frontendImports!.Candidates(current, module).Select(c => ResolveFrontendFile(c, input.Files)).FirstOrDefault(p => p != null);
                if (path != null && ConsumerExport(path, original, target, exports, depth + 1) is {} state) matches.Add(state);
            }
            return matches is [var result] ? result : null;
        }

        private sealed partial class FrontendFile
        {
            private FunctionInfo[]? functions;
            private int[]? callNodes;
            private bool? canLinkCalls;
            internal bool CanLinkCalls => canLinkCalls ??= Valid(0) && !Nodes(0).Any(n => Kind(n) == "with_statement" ||
                Kind(n) == "call_expression" && Text(Field(n, "function")) == "eval");
            internal int[] Calls => callNodes ??= Nodes(0).Where(n => Kind(n) == "call_expression").ToArray();
            internal FunctionInfo[] Functions => functions ??= Nodes(0)
                .Where(n => (Callable(n) || Kind(n) == "generator_function_declaration") && !tree.Ancestors(n).Any(i => Callable(i) || Kind(i) == "method_definition"))
                .Select(n =>
                {
                    int name = Field(n, "name");
                    if (name < 0 && Kind(Parent(n)) == "variable_declarator") name = Field(Parent(n), "name");
                    var parameters = Children(Field(n, "parameters")).Select(p => Kind(p) == "required_parameter" ? Field(p, "pattern") : p)
                        .Select(p => Kind(p) == "identifier" ? Text(p) : null).ToArray();
                    return new FunctionInfo(this, n, Kind(name) == "identifier" ? Text(name) : "", parameters);
                }).Where(f => f.Name.Length > 0).ToArray();
            internal FunctionInfo? OwnerAt(int offset) => Functions.Where(f => tree[f.Node].Start <= offset && offset < tree[f.Node].End)
                .MinBy(f => tree[f.Node].End - tree[f.Node].Start);
            internal bool Rewritten(FunctionInfo fn, string name) => Nodes(fn.Node).Any(n => Kind(n) is ("assignment_expression" or "augmented_assignment_expression" or "update_expression") &&
                Text(Either(n, "left", "argument")) == name);
            internal List<Forwarded> Forwarders(FunctionInfo owner, int slot, out bool cut)
            {
                List<Forwarded> states = [new(owner, slot, [])];
                var seen = new HashSet<(string, int)> { (owner.Name, slot) };
                cut = false;
                for (int i = 0; i < states.Count && states.Count < 24; i++)
                {
                    var state = states[i];
                    if (state.Bridges.Length >= 3 || Functions.Count(f => f.Name == state.Function.Name) != 1) continue;
                    foreach (int call in Calls.Where(n => Text(Field(n, "function")) == state.Function.Name))
                    {
                        int caller = tree.Ancestors(call).FirstOrDefault(Callable, -1);
                        if (Functions.FirstOrDefault(f => f.Node == caller) is not {} enclosing || Shadowed(call, state.Function.Name)) continue;
                        int arg = Children(Field(call, "arguments")).Skip(state.Slot).FirstOrDefault(-1);
                        if (Kind(arg) != "identifier") continue;
                        string parameter = Text(arg);
                        int forwarded = System.Array.IndexOf(enclosing.Parameters, parameter);
                        if (forwarded < 0 || Rewritten(enclosing, parameter) || !seen.Add((enclosing.Name, forwarded))) continue;
                        states.Add(new(enclosing, forwarded, [call, .. state.Bridges]));
                        if (states.Count == 24) { cut = true; break; }
                    }
                }
                return states;
            }
            internal Dictionary<string, Forwarded> CallerExports(List<Forwarded> states)
            {
                var result = new Dictionary<string, Forwarded>(StringComparer.Ordinal);
                foreach (int n in Children(0).Where(n => Kind(n) == "export_statement" && Field(n, "source") < 0 && !tree.Children(n).Any(i => Kind(i) == "type")))
                {
                    foreach (int spec in Nodes(n).Where(i => Kind(i) == "export_specifier" && !tree.Children(i).Any(j => Kind(j) == "type")))
                        if (states.FirstOrDefault(s => s.Function.Name == Text(Field(spec, "name"))) is {} state) result[Text(Either(spec, "alias", "name"))] = state;
                    int declaration = Either(n, "declaration", "value");
                    foreach (var state in states.Where(s => Contains(declaration, s.Function.Node) || Kind(declaration) == "identifier" && Text(declaration) == s.Function.Name))
                        result[tree.Children(n).Any(i => Kind(i) == "default") ? "default" : state.Function.Name] = state;
                }
                foreach (int n in Nodes(0).Where(n => Kind(n) == "assignment_expression" && !tree.Ancestors(n).Any(Callable)))
                {
                    string left = Text(Field(n, "left")), right = Text(Field(n, "right"));
                    string? key = left == "module.exports" ? "default" : left.StartsWith("exports.") ? left[8..] : left.StartsWith("module.exports.") ? left[15..] : null;
                    if (key != null && states.FirstOrDefault(s => s.Function.Name == right) is {} state) result[key] = state;
                }
                return result;
            }
            internal IEnumerable<(string Module, string Name)> Reexported(string name)
            {
                foreach (int n in Children(0).Where(i => Kind(i) == "export_statement" && Field(i, "source") >= 0 && !tree.Children(i).Any(c => Kind(c) == "type")))
                {
                    if (tree.Children(n).Any(i => Kind(i) == "*") && name != "default") yield return (Module(n), name);
                    foreach (int spec in Nodes(n).Where(i => Kind(i) == "export_specifier" && Text(Either(i, "alias", "name")) == name && !tree.Children(i).Any(c => Kind(c) == "type")))
                        yield return (Module(n), Text(Field(spec, "name")));
                }
            }

            private (string Observed, string Module, string Name, int Node, int[] Arguments, bool Require)[]? importedCalls;
            internal (string Observed, string Module, string Name, int Node, int[] Arguments, bool Require)[] ImportedCallSites()
            {
                if (importedCalls != null) return importedCalls;
                var bindings = new Dictionary<string, (string Module, string? Name, bool Require, int Declaration)>(StringComparer.Ordinal);
                foreach (int import in Imports.Where(i => !tree.Text(i).StartsWith("import type "u8)))
                    foreach (int n in Nodes(import))
                    {
                        if (Kind(n) == "identifier" && Kind(Parent(n)) is "import_clause" or "namespace_import")
                            bindings[Text(n)] = (Module(import), Kind(Parent(n)) == "import_clause" ? "default" : null, false, import);
                        if (Kind(n) == "import_specifier" && !tree.Text(n).StartsWith("type "u8))
                            bindings[Text(Either(n, "alias", "name"))] = (Module(import), Text(Field(n, "name")), false, import);
                    }
                foreach (int n in Nodes(0).Where(i => Kind(i) == "variable_declarator"))
                {
                    int value = Field(n, "value"), pattern = Field(n, "name");
                    if (Kind(value) != "call_expression" || Text(Field(value, "function")) != "require" ||
                        Children(Field(value, "arguments")).ToArray() is not [int arg] || Kind(arg) != "string") continue;
                    string module = Text(arg).Trim('\'', '"');
                    if (Kind(pattern) == "identifier") bindings[Text(pattern)] = (module, null, true, n);
                    else if (Kind(pattern) == "object_pattern")
                        foreach (int part in Children(pattern))
                        {
                            int key = Kind(part) == "pair_pattern" ? Field(part, "key") : part, visible = Kind(part) == "pair_pattern" ? Field(part, "value") : part;
                            bindings[Text(visible)] = (module, Text(key), true, n);
                        }
                }
                var results = new List<(string, string, string, int, int[], bool)>();
                foreach (int call in Calls)
                {
                    int callee = Field(call, "function"), obj = Field(callee, "object");
                    string head = Kind(callee) == "identifier" ? Text(callee) : Kind(obj) == "identifier" ? Text(obj) : "";
                    if (!bindings.TryGetValue(head, out var b) || Written(head)) continue;
                    if (b.Require ? Declaration(obj >= 0 ? obj : callee) != b.Declaration : Shadowed(call, head)) continue;
                    if (obj >= 0 && b.Name != null) continue;
                    string? export = obj >= 0 ? Text(Field(callee, "property")) : b.Name ?? (b.Require ? "default" : null);
                    if (export != null) results.Add((string.Concat(Text(callee).Where(c => !char.IsWhiteSpace(c))), b.Module, export, call, Children(Field(call, "arguments")).ToArray(), b.Require));
                }
                return importedCalls = [.. results];
            }
        }
    }
}
