using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private readonly Dictionary<string, FrontendFile?> frontendFiles = new(StringComparer.Ordinal);

        private FrontendFile? FrontendDocument(SourceFile file)
        {
            if (frontendFiles.TryGetValue(file.Relative, out var document)) return document;
            if ((JavaScriptAnalysis.Supports(file.Language) || VueSfc.Supports(file.Relative)) && new FileInfo(file.FullPath).Length <= 512 * 1024)
            {
                if (!sources.TryGetValue(file.Relative, out var source)) sources[file.Relative] = source = new(file);
                if (VueSfc.Supports(file.Relative))
                {
                    var component = new VueSfc(file.Relative, source);
                    if (component.Setup) document = new(file.Relative, source, new(component.Language, component.Script));
                }
                else document = new(file.Relative, source, new(file.Language!.Value, source.Bytes));
            }
            return frontendFiles[file.Relative] = document;
        }

        private bool AddFrontendFacts(List<JsonObject> facts, JsonObject item, ref bool auxiliary)
        {
            string rule = V(item, "rule_id");
            bool vueDom = Tagged(item, "vue-dom-ref");
            bool vue = rule == "vue-sfc-v-html-output" || vueDom;
            if (!vue && !rule.EndsWith("-react-dangerous-html-output", StringComparison.Ordinal) && !rule.EndsWith("-solid-inner-html-output", StringComparison.Ordinal)) return false;
            var file = FrontendDocument(input.Files[EvidencePath(item)]);
            if (file == null || item["captures"]?["content"]?["location"]?.Deserialize(OutputContext.Default.Location) is not {} location) return false;
            var packet = new FrontendPacket(V(item, "id"));
            if (vue)
            {
                var props = vueDom ? file.VueDomProps(facts, location, packet) :
                    file.VueProps(CaptureText(item, "content")!.Trim(), (int)Num(item["location"]!["start"]!["byte_offset"])!, packet);
                if (props.Count > 0)
                    foreach (var candidate in input.Files.Values.Where(f => VueSfc.Supports(f.Relative)).OrderBy(f => f.Relative, ChangedSnapshot.PathOrder))
                        FrontendDocument(candidate)?.VueCaller(file.Path, props, packet);
            }
            else
            {
                int operand = file.Nodes(0).FirstOrDefault(n => file.Tree[n].Start == location.Start.ByteOffset && file.Tree[n].End == location.End.ByteOffset && file.Valid(n), -1);
                if (operand < 0) return false;
                var inspected = file.Dependencies(operand, packet, output: true);
                if (file.Contract(operand, inspected, packet) is {} contract)
                {
                    string stem = Path.GetFileNameWithoutExtension(file.Path);
                    if (stem == "index") stem = Path.GetFileName(Path.GetDirectoryName(file.Path)) ?? "";
                    foreach (var candidate in input.Files.Values.OrderBy(f => f.Relative, ChangedSnapshot.PathOrder))
                    {
                        bool local = candidate.Relative == file.Path;
                        if (!local && (!contract.Exported || candidate.Language is not (Language.Javascript or Language.Tsx) || !CallerTextMatches(candidate, [stem]))) continue;
                        var caller = local ? file : FrontendDocument(candidate);
                        caller?.Callers(contract, file.Path, packet, input.Files);
                    }
                }
            }
            AddFrontendHelpers(packet);
            var astFacts = packet.Entries.Select(e => e.ToJson(packet.Id)).ToList();
            var helpers = new List<JsonObject>();
            if (astFacts.Count > 0) auxiliary |= javaScriptNames.Value.FrontendDefinitions(astFacts, helpers);
            var ordered = packet.Entries.OrderByDescending(e => e.Role == "frontend_imported_helper_context" || e.Role.StartsWith("frontend_helper_", StringComparison.Ordinal))
                .Select(e => (File: (FrontendFile?)e.File, e.Excerpt, Id: packet.Id)).Concat(helpers.Select(f =>
                    (File: FrontendDocument(input.Files[EvidencePath(f)]), Excerpt: V(f, "excerpt"), Id: V(f, "evidence_id"))));
            var imports = new HashSet<(FrontendFile, int)>();
            foreach (var (document, excerpt, sourceId) in ordered)
            {
                if (imports.Count >= 4) break;
                if (document == null || FrontendDocument(input.Files[document.Path]) is not {} script) continue;
                foreach (int import in script.MatchingImports(excerpt))
                {
                    if (!imports.Add((script, import))) continue;
                    var entry = new FrontendFact(script, import, "frontend_import_binding_context", script.IsVue ? "Vue caller/helper import" : "frontend helper/component imports", script.Text(import));
                    facts.Add(entry.ToJson(sourceId.StartsWith("fact-artifact-", StringComparison.Ordinal) ? null : sourceId));
                    if (imports.Count >= 4) break;
                }
            }
            facts.AddRange(astFacts);
            facts.AddRange(helpers);
            return packet.Partial;
        }

        private const string JsxNavigation = "bounded JSX component prop/caller navigation; caller trust, reaching values and controls require review 1";

        private sealed record FrontendFact(FrontendFile File, int Node, string Role, string Symbol, string Excerpt)
        {
            internal JsonObject ToJson(string? id)
            {
                var row = File.Tree[Node];
                var location = JsonSerializer.SerializeToNode(File.Source.Locate(row.Start, row.End), OutputContext.Default.Location)!;
                return NeighborhoodFact(Role, Symbol, location, Excerpt, "ast", File.IsVue ? "bounded Vue operand/writer navigation; reaching values and controls require review 1" : JsxNavigation, id);
            }
        }

        private sealed class FrontendPacket(string id)
        {
            public string Id => id;
            public bool Partial;
            public List<FrontendFact> Entries { get; } = [];
            internal int Count(string role) => Entries.Count(e => e.Role == role);
            internal List<(FrontendFile File, int Node)> Existing { get; } = [];
            internal bool Covers(FrontendFile file, int n) => Existing.Any(e => e.File == file && file.Contains(e.Node, n)) || Entries.Any(e => e.File == file && file.Contains(e.Node, n));
            internal bool Add(FrontendFile file, int n, string role, string symbol, int limit = int.MaxValue)
            {
                if (n < 0 || Entries.Any(e => e.File == file && e.Node == n && e.Role == role)) return false;
                if (Count(role) >= limit || file.Tree[n].End - file.Tree[n].Start > 2048) { Partial = true; return false; }
                Entries.Add(new(file, n, role, symbol, ReviewNameIndex.Redact(symbol, file.Text(n))));
                return true;
            }
        }

        private sealed record PropContract(string Name, string[] Props, HashSet<string> Names, bool Default)
        {
            internal bool Exported => Default || Names.Count > 0;
            internal string Symbol => string.Join(", ", Props.Select(p => Name + "." + p));
        }

        private sealed partial class FrontendFile(string path, SourceText source, SyntaxTree tree)
        {
            internal bool IsVue => VueSfc.Supports(path);
            internal string Path => path;
            internal SourceText Source => source;
            internal SyntaxTree Tree => tree;
            internal IEnumerable<int> Nodes(int n) => n < 0 ? [] : Enumerable.Range(n, tree[n].Next - n);
            internal string Text(int n) => n < 0 ? "" : Encoding.UTF8.GetString(tree.Text(n));
            internal string Kind(int n) => n < 0 ? "" : tree.KindName(n);
            internal bool Valid(int n) => n >= 0 && !tree[n].HasError && !tree[n].Missing && tree[n].Kind != ushort.MaxValue;
            internal bool Contains(int parent, int n) => parent >= 0 && n >= parent && n < tree[parent].Next;
            private int Parent(int n) => n < 0 ? -1 : tree[n].Parent;
            internal int Field(int n, string key) => tree.Field(n, key);
            private int Either(int n, string a, string b) => Field(n, a) is >= 0 and var value ? value : Field(n, b);
            internal IEnumerable<int> Children(int n) => tree.Children(n).Where(i => tree[i].Named && !tree[i].Extra);
            private bool Callable(int n) => Kind(n) is "function_declaration" or "arrow_function" or "function_expression";
            private bool Scope(int n) => Callable(n) || Kind(n) is "statement_block" or "program";
            private bool NameIn(int n, string name) => Nodes(n).Any(i => Kind(i) is ("identifier" or "shorthand_property_identifier_pattern") && Text(i) == name);
            private bool IdentifierRead(int n) => Kind(n) is "identifier" or "shorthand_property_identifier";
            private bool IsConst(int binding) => binding >= 0 && tree.Text(Parent(binding)).TrimStart((byte)' ').StartsWith("const "u8);
            private bool Written(string name) => Nodes(0).Any(n => Kind(n) is ("assignment_expression" or "augmented_assignment_expression") && Text(Field(n, "left")) == name);

            private ILookup<(int Scope, string Name), int>? declarations;
            private ILookup<(int Scope, string Name), int> IndexDeclarations() =>
                (from n in Nodes(0) where Kind(n) == "variable_declarator"
                 let scope = tree.Ancestors(n).First(Scope)
                 from name in Nodes(Field(n, "name")).Where(i => Kind(i) is "identifier" or "shorthand_property_identifier_pattern").Select(Text).Distinct()
                 select (scope, name, n)).ToLookup(x => (x.scope, x.name), x => x.n);

            private int Declaration(int use)
            {
                declarations ??= IndexDeclarations();
                string name = Text(use);
                foreach (int scope in tree.Ancestors(use).Where(Scope))
                {
                    if (Callable(scope) && NameIn(Either(scope, "parameters", "parameter"), name)) return -1;
                    var bindings = declarations[(scope, name)].Take(2).ToArray();
                    if (bindings.Length > 0) return bindings is [int binding] && binding < use && Valid(binding) ? binding : -1;
                }
                return -1;
            }

            private int[]? imports;
            internal int[] Imports => imports ??= Children(0).Where(n => Kind(n) == "import_statement" && Valid(n)).ToArray();
            internal IEnumerable<int> MatchingImports(string excerpt) => Imports.Where(n => tree[n].End - tree[n].Start <= 2048 &&
                Nodes(n).Any(i => Kind(i) == "identifier" && MentionsIdentifier(excerpt, Text(i))));
            internal string Module(int import) => Text(Field(import, "source")).Trim('\'', '"');

            internal List<int> Dependencies(int seed, FrontendPacket packet, bool output, string? dependencyRole = null)
            {
                string role = dependencyRole ?? (output ? "frontend_output_producer_context" : "frontend_prop_producer_context");
                var inspected = new List<int> { seed };
                var visited = new HashSet<int>();
                if (output && Kind(seed) != "identifier" && !packet.Covers(this, seed))
                    packet.Add(this, seed, role, "HTML input expression; transformations require review", 4);
                List<int> seeds = [seed];
                for (int depth = 0; depth < 2 && seeds.Count > 0; depth++)
                {
                    var next = new List<int>();
                    foreach (int name in seeds.SelectMany(Nodes).Where(IdentifierRead))
                    {
                        int binding = Declaration(name);
                        if (!IsConst(binding)) continue;
                        if (Kind(Field(binding, "name")) != "identifier") { State(binding, name, packet, next); continue; }
                        if (!visited.Add(binding) || IsVue && PropsMacro(binding) >= 0) continue;
                        if (!packet.Covers(this, binding) && !packet.Add(this, binding, role, "candidate local input; reaching value and transformations require review", 4)) continue;
                        if (Field(binding, "value") is >= 0 and var value) next.Add(value);
                    }
                    inspected.AddRange(next);
                    seeds = next;
                }
                return inspected;
            }

            private bool Shadowed(int use, string name) => tree.Ancestors(use).Where(Callable).Any(owner =>
                NameIn(Either(owner, "parameters", "parameter"), name) || Nodes(owner).Any(n => Kind(n) is ("variable_declarator" or "function_declaration") && Text(Field(n, "name")) == name));

            private bool ReactApi(int callee, params ReadOnlySpan<string> methods)
            {
                bool member = Kind(callee) == "member_expression";
                int root = member ? Field(callee, "object") : callee;
                if (Kind(root) != "identifier" || member && !methods.Contains(Text(Field(callee, "property")))) return false;
                string name = Text(root);
                if (Shadowed(callee, name) || Written(name) || member && Written(Text(callee))) return false;
                foreach (int import in Imports.Where(n => Module(n) == "react" && !tree.Text(n).StartsWith("import type "u8)))
                {
                    foreach (int part in Nodes(import))
                    {
                        if (member && Kind(part) == "identifier" && Text(part) == name && Kind(Parent(part)) is "import_clause" or "namespace_import") return true;
                        if (!member && Kind(part) == "import_specifier" && Text(Either(part, "alias", "name")) == name && methods.Contains(Text(Field(part, "name")))) return true;
                    }
                }
                return false;
            }

            private void State(int binding, int use, FrontendPacket packet, List<int> inputs)
            {
                int pattern = Field(binding, "name"), value = Field(binding, "value");
                if (Kind(pattern) != "array_pattern" || Children(pattern).ToArray() is not [int first, int setter] ||
                    Kind(first) != "identifier" || Kind(setter) != "identifier" || Text(first) != Text(use) ||
                    Kind(value) != "call_expression" || !ReactApi(Field(value, "function"), "useState")) return;
                int owner = tree.Ancestors(binding).FirstOrDefault(Callable, -1);
                if (owner < 0 || !packet.Add(this, binding, "frontend_state_declaration_context", $"{Text(first)} / {Text(setter)}; initializer is not the final state", 2)) return;
                inputs.AddRange(Children(Field(value, "arguments")));
                foreach (int call in Nodes(owner).Where(n => Kind(n) == "call_expression" && Valid(n)))
                {
                    int callee = Field(call, "function");
                    if (Kind(callee) != "identifier" || Text(callee) != Text(setter) || Declaration(callee) != binding) continue;
                    int writer = call, callback = tree.Ancestors(call).First(Callable);
                    if (callback != owner)
                    {
                        int args = Parent(callback), effect = Parent(args);
                        int context = Kind(args) == "arguments" && Kind(effect) == "call_expression" && ReactApi(Field(effect, "function"), "useEffect") ? effect : callback;
                        if (Valid(context) && tree[context].End - tree[context].Start <= 2048) writer = context;
                        else packet.Partial = true;
                    }
                    if (packet.Add(this, writer, "frontend_state_writer_context", $"{Text(setter)} writer candidate; invocation, branches and later updates require review", 3))
                        inputs.AddRange(Children(Field(call, "arguments")));
                }
            }
        }
    }
}
