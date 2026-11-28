using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private List<AngularDecl>? angularRegistry;
        private readonly Dictionary<AngularDecl, List<AngularLink>> angularVisibility = [];
        private sealed record AngularProof(FrontendFile File, int Node, string Role, string Symbol);
        private sealed record AngularLink(AngularDecl Target, List<AngularProof> Proof);
        private sealed class AngularDecl(FrontendFile file, int owner, int metadata, string kind)
        {
            internal FrontendFile File => file;
            internal int Owner => owner;
            internal string Kind => kind;
            internal string Name { get; } = file.Text(file.Field(owner, "name"));
            internal bool Partial;
            internal Dictionary<string, int> Properties = [];
            internal HashSet<string> Exports = [];
            internal int Property(string key) => Properties.GetValueOrDefault(key, -1);
            internal Dictionary<string, List<string>> Arrays = [];
            internal IEnumerable<string> Names(string key) => Arrays.TryGetValue(key, out var list) ? list : [];
            internal AngularProof Metadata => new(file, metadata, kind switch
            {
                "Pipe" => "frontend_pipe_metadata_context", "Directive" => "frontend_directive_metadata_context",
                "NgModule" => "frontend_module_registration_context", _ => "frontend_component_template_context"
            }, Name);
            private int[]? members;
            internal int[] Members => members ??= ClassMembers().ToArray();
            private IEnumerable<int> ClassMembers()
            {
                for (int n = owner + 1; n < file.Tree[owner].Next; n++)
                {
                    if (file.Kind(n) == "class_declaration") n = file.Tree[n].Next - 1;
                    else yield return n;
                }
            }
        }

        private sealed partial class FrontendFile
        {
            private Dictionary<string, (string Module, string Name, int Statement)>? angularImports;
            internal Dictionary<string, (string Module, string Name, int Statement)> AngularImports
            {
                get
                {
                    if (angularImports != null) return angularImports;
                    angularImports = [];
                    foreach (int statement in Imports)
                    {
                        string module = Module(statement);
                        foreach (int spec in Nodes(statement))
                        {
                            if (Kind(spec) == "import_specifier")
                                angularImports[Text(Either(spec, "alias", "name"))] = (module, Text(Field(spec, "name")), statement);
                            else if (Kind(spec) == "identifier" && Kind(Parent(spec)) is "import_clause" or "namespace_import")
                                angularImports[Text(spec)] = (module, Kind(Parent(spec)) == "namespace_import" ? "*" : "default", statement);
                        }
                    }
                    return angularImports;
                }
            }

            internal string? AngularImported(string expression, string module = "@angular/core")
            {
                string[] parts = expression.Split('.');
                if (!AngularImports.TryGetValue(parts[0], out var import) || import.Module != module) return null;
                return parts.Length == 1 ? import.Name : parts.Length == 2 && import.Name == "*" ? parts[1] : null;
            }
            internal string? AngularLiteral(int node) => Kind(node) is ("string" or "template_string") && Valid(node) &&
                !Nodes(node).Any(n => Kind(n) == "template_substitution") && Text(node) is { Length: >= 2 } raw && !raw.Contains('\\') ? raw[1..^1] : null;
            internal int AngularPair(int obj, string name) => Children(obj).Where(n => Text(Field(n, "key")).Trim('\'', '"') == name)
                .Select(n => Field(n, "value")).FirstOrDefault(-1);
            internal IEnumerable<AngularDecl> AngularDeclarations()
            {
                foreach (int owner in Nodes(0).Where(n => Kind(n) == "class_declaration"))
                {
                    int parent = Parent(owner);
                    var calls = Children(owner).Concat(Kind(parent) == "export_statement" ? Children(parent) : [])
                        .Where(n => Kind(n) == "decorator").SelectMany(Children)
                        .Select(n => (Call: n, Kind: AngularImported(Text(Field(n, "function")))))
                        .Where(p => p.Kind is "Component" or "Pipe" or "NgModule" or "Directive").ToArray();
                    if (calls is not [var decorator] || Children(Field(decorator.Call, "arguments")).ToArray() is not [int obj] || Kind(obj) != "object" || !Valid(obj)) continue;
                    var decl = new AngularDecl(this, owner, decorator.Call, decorator.Kind!);
                    if (Kind(parent) == "export_statement") decl.Exports.Add(Text(parent).Contains("export default ") ? "default" : decl.Name);
                    foreach (int exp in Children(0).Where(n => Kind(n) == "export_statement" && Field(n, "source") < 0))
                        foreach (int spec in Nodes(exp).Where(n => Kind(n) == "export_specifier" && Text(Field(n, "name")) == decl.Name))
                            decl.Exports.Add(Text(Either(spec, "alias", "name")));
                    foreach (int pair in Children(obj))
                    {
                        int key = Field(pair, "key"), val = Field(pair, "value");
                        if (key < 0 || val < 0 || Kind(key) == "computed_property_name" || !decl.Properties.TryAdd(Text(key).Trim('\'', '"'), val))
                        { decl.Partial = true; decl.Properties.Clear(); break; }
                    }
                    foreach (string key in new[] { "imports", "exports", "declarations" })
                    {
                        int array = decl.Property(key);
                        if (array < 0) continue;
                        if (Kind(array) != "array") { decl.Partial = true; continue; }
                        var values = decl.Arrays[key] = [];
                        foreach (int entry in Children(array))
                        {
                            int item = entry;
                            if (Kind(item) == "call_expression" && AngularImported(Text(Field(item, "function"))) == "forwardRef" &&
                                Children(Field(item, "arguments")).ToArray() is [int callback] && Kind(callback) == "arrow_function") item = Field(callback, "body");
                            if (values.Count == 128) { decl.Partial = true; break; }
                            if (Kind(item) == "identifier") values.Add(Text(item)); else decl.Partial = true;
                        }
                    }
                    yield return decl;
                }
            }
        }

        private AngularLink? AngularResolve(AngularDecl from, string name)
        {
            var file = from.File;
            if (!file.AngularImports.TryGetValue(name, out var import))
            {
                var local = angularRegistry!.Where(d => d.File == file && d.Name == name).Take(2).ToArray();
                return local is [var same] ? new(same, []) : null;
            }
            if (!import.Module.StartsWith('.')) return null;
            var parts = file.Path.Split('/').SkipLast(1).ToList();
            foreach (string part in import.Module.Split('/'))
            {
                if (part is "" or ".") continue;
                if (part != "..") parts.Add(part);
                else if (parts.Count == 0) return null;
                else parts.RemoveAt(parts.Count - 1);
            }
            string path = string.Join('/', parts);
            var candidates = new HashSet<string>(StringComparer.Ordinal) { path, path + ".ts", path + ".tsx", path + ".js", path + "/index.ts" };
            var targets = angularRegistry!.Where(d => candidates.Contains(d.File.Path) && d.Exports.Contains(import.Name)).Take(2).ToArray();
            return targets is [var target] ? new(target, [new(file, import.Statement, "frontend_import_binding_context", name)]) : null;
        }

        private List<AngularLink> AngularVisible(AngularDecl component)
        {
            if (angularVisibility.TryGetValue(component, out var cached)) return cached;
            var result = new Dictionary<AngularDecl, AngularLink>();
            void Expose(AngularLink link, int depth)
            {
                var target = link.Target;
                if (target.Kind != "NgModule")
                {
                    if (target.File.Text(target.Property("standalone")) != "false") result.TryAdd(target, link);
                    return;
                }
                if (depth == 2) return;
                var available = target.Names("imports").Concat(target.Names("declarations")).Select(n => AngularResolve(target, n)?.Target).ToHashSet();
                foreach (string name in target.Names("exports"))
                    if (AngularResolve(target, name) is {} child && available.Contains(child.Target))
                        Expose(new(child.Target, [.. link.Proof, target.Metadata, .. child.Proof]), depth + 1);
            }
            foreach (string name in component.Names("imports"))
                if (AngularResolve(component, name) is {} link) Expose(link, 0);
            foreach (var module in angularRegistry!.Where(d => d.Kind == "NgModule"))
            {
                var declared = module.Names("declarations").Select(n => AngularResolve(module, n)).OfType<AngularLink>().ToArray();
                if (!declared.Any(l => l.Target == component)) continue;
                foreach (var link in declared) result.TryAdd(link.Target, new(link.Target, [.. link.Proof, module.Metadata]));
                foreach (string name in module.Names("imports"))
                    if (AngularResolve(module, name) is {} link) Expose(new(link.Target, [.. link.Proof, module.Metadata]), 0);
            }
            result.Remove(component);
            return angularVisibility[component] = [.. result.Values];
        }

        private sealed class AngularPacket(int limit)
        {
            internal bool Partial;
            internal List<JsonObject> Facts = [];
            private readonly HashSet<(string, int, int, string)> seen = [];
            private int bytes;
            internal void Add(AngularProof proof)
            {
                var row = proof.File.Tree[proof.Node];
                int end = Math.Min(row.End, row.Start + 2048);
                while (end < row.End && (proof.File.Source.Bytes[end] & 0xc0) == 0x80) end--;
                Partial |= end < row.End;
                Add(proof.File.Source.Match(row.Start, end, false), proof.Role, proof.Symbol, true);
            }
            internal void Add(SourceMatch match, string role, string symbol, bool ast = false)
            {
                var loc = match.Location;
                int size = loc.End.ByteOffset - loc.Start.ByteOffset;
                if (!seen.Add((loc.Path, loc.Start.ByteOffset, loc.End.ByteOffset, role))) return;
                if (Facts.Count >= limit || bytes + size > 6144 || size > 2048) { Partial = true; return; }
                bytes += size;
                Facts.Add(NeighborhoodFact(role, symbol, JsonSerializer.SerializeToNode(loc, OutputContext.Default.Location)!, match.Text, ast ? "ast" : "textual",
                    ast ? "explicit imported Angular Component metadata; navigation only 1" : "explicit Angular template; source-mapped bounded navigation, not reaching-value, actor or sanitization proof 2"));
            }
        }
    }
}
