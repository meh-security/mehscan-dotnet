using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private bool AddMemberFacts(List<JsonObject> facts, JsonObject[] sites, int limit)
        {
            var targets = new HashSet<(string Member, string Caller, string Module, string? Export)>();
            foreach (var group in sites.GroupBy(EvidencePath))
            {
                var doc = FrontendDocument(input.Files[group.Key]);
                if (doc == null) continue;
                var ranges = group.Select(s => s["location"]!.Deserialize(OutputContext.Default.Location)!).ToArray();
                foreach (var (member, module, export) in doc.ImportedMembers(ranges)) targets.Add((member, group.Key, module, export));
            }
            bool limited = targets.Count > limit * 2;
            var results = new List<(string Member, FrontendFile Document, Location Location)>();
            foreach (var target in targets.OrderByDescending(t => ReviewNameIndex.Priority(t.Member)).ThenBy(t => t.Member, StringComparer.Ordinal)
                .ThenBy(t => t.Caller, ChangedSnapshot.PathOrder).ThenBy(t => t.Module, StringComparer.Ordinal).ThenBy(t => t.Export, StringComparer.Ordinal).Take(limit * 2))
            {
                frontendImports ??= new(input.Files.Values);
                string? path = frontendImports.Candidates(target.Caller, target.Module).Select(c => ResolveFrontendFile(c, input.Files)).FirstOrDefault(p => p != null);
                if (path == null || FrontendDocument(input.Files[path]) is not {} doc) continue;
                int n = doc.MemberDefinition(target.Export, target.Member);
                if (n < 0) continue;
                var loc = doc.Source.Locate(doc.Tree[n].Start, doc.Tree[n].End);
                if (!results.Any(r => r.Location == loc)) results.Add((target.Member, doc, loc));
            }
            limited |= results.Count > limit;
            foreach (var (name, doc, loc) in results.OrderBy(r => r.Location.End.Line - r.Location.Start.Line >= 39)
                .ThenByDescending(r => ReviewNameIndex.Priority(r.Member)).Take(limit))
            {
                if (facts.Any(f => EvidencePath(f) == loc.Path && Num(f["location"]!["start"]!["byte_offset"]) <= (ulong)loc.Start.ByteOffset &&
                    Num(f["location"]!["end"]!["byte_offset"]) >= (ulong)loc.End.ByteOffset)) continue;
                int last = loc.End.Line - (loc.End.Column == 1 ? 1 : 0), end = Math.Min(last, loc.Start.Line + 39);
                var slice = doc.Source.Slice(loc.Start.Line, end, out bool clipped);
                string excerpt = ReviewNameIndex.Redact(name, slice.Text);
                clipped |= end < last;
                facts.Add(NeighborhoodFact(!clipped && excerpt == slice.Text ? "imported_member_definition_context" : "imported_member_prefix_context", name,
                    JsonSerializer.SerializeToNode(slice.Location, OutputContext.Default.Location)!, excerpt, "textual",
                    "AST declared member through an explicit source import; navigation only, runtime dispatch/control effectiveness not established"));
                if (clipped) return true;
            }
            return limited;
        }

        private sealed partial class FrontendFile
        {
            private sealed record MemberIndex(Dictionary<string, (string Module, string? Export)> Imports, HashSet<string> Blocked,
                HashSet<string> Mutated, Dictionary<string, int> Locals, Dictionary<string, int> Exports, int[] Uses);
            private MemberIndex? memberIndex;
            private bool membersIndexed;
            private MemberIndex? Members()
            {
                if (membersIndexed) return memberIndex;
                membersIndexed = true;
                if (!Valid(0)) return null;
                var index = new MemberIndex([], [], [], [], [], Nodes(0).Where(n => Kind(n) == "member_expression").ToArray());
                foreach (int n in Nodes(0))
                {
                    if (Kind(n) == "with_statement" || Kind(n) == "call_expression" && Text(Field(n, "function")) == "eval") return null;
                    int left = Kind(n) switch
                    {
                        "variable_declarator" or "class_declaration" or "class" or "function_declaration" or "function_expression" => Field(n, "name"),
                        "assignment_expression" or "augmented_assignment_expression" or "update_expression" => Either(n, "left", "argument"),
                        _ => -1
                    };
                    foreach (string name in Nodes(left).Where(i => Kind(i) is "identifier" or "shorthand_property_identifier_pattern").Select(Text))
                    {
                        index.Blocked.Add(name);
                        if (Kind(n) is "assignment_expression" or "augmented_assignment_expression" or "update_expression") index.Mutated.Add(name);
                    }
                    foreach (int param in Nodes(Either(n, "parameters", "parameter")).Where(i => Kind(i) is "identifier" or "shorthand_property_identifier_pattern"))
                        index.Blocked.Add(Text(param));
                }
                foreach (int import in Imports.Where(i => !tree.Text(i).StartsWith("import type "u8)))
                    foreach (int n in Nodes(import))
                    {
                        if (Kind(n) == "identifier" && Kind(Parent(n)) is "namespace_import" or "import_clause")
                            index.Imports[Text(n)] = (Module(import), Kind(Parent(n)) == "import_clause" ? "default" : null);
                        if (Kind(n) == "import_specifier" && !tree.Text(n).StartsWith("type "u8))
                            index.Imports[Text(Either(n, "alias", "name"))] = (Module(import), Text(Field(n, "name")));
                    }
                foreach (int top in Children(0))
                {
                    bool exported = Kind(top) == "export_statement" && Field(top, "source") < 0;
                    int decl = exported ? Either(top, "declaration", "value") : top;
                    IEnumerable<int> bindings = Kind(decl) is "lexical_declaration" or "variable_declaration" ? Children(decl).Where(n => Kind(n) == "variable_declarator") : [decl];
                    foreach (int binding in bindings)
                    {
                        int key = Field(binding, "name");
                        if (Kind(key) is not ("type_identifier" or "identifier")) continue;
                        int value = Field(binding, "value");
                        index.Locals[Text(key)] = value >= 0 ? value : binding;
                        if (exported && !tree.Children(top).Any(n => Kind(n) == "default")) index.Exports[Text(key)] = key;
                    }
                    if (!exported) continue;
                    if (tree.Children(top).Any(n => Kind(n) == "default")) index.Exports["default"] = decl;
                    foreach (int spec in Nodes(top).Where(n => Kind(n) == "export_specifier"))
                        index.Exports[Text(Either(spec, "alias", "name"))] = Field(spec, "name");
                }
                return memberIndex = index;
            }

            internal IEnumerable<(string Member, string Module, string? Export)> ImportedMembers(Location[] scopes)
            {
                if (Members() is not {} index) yield break;
                foreach (int n in index.Uses)
                {
                    if (!scopes.Any(s => s.Start.ByteOffset <= tree[n].Start && s.End.ByteOffset >= tree[n].End)) continue;
                    int obj = Field(n, "object"), member = Field(n, "property");
                    if (Kind(obj) != "identifier" || Kind(member) != "property_identifier" || index.Blocked.Contains(Text(obj)) ||
                        !index.Imports.TryGetValue(Text(obj), out var import)) continue;
                    string name = Text(member);
                    if (ReviewNameIndex.IsReviewMember(name, Kind(Parent(n)) == "call_expression"))
                        yield return (name, import.Module, import.Export);
                }
            }

            private bool MemberCallable(int n) => Callable(n) || Kind(n) is "generator_function" or "generator_function_declaration" or "function";
            internal int MemberDefinition(string? export, string member)
            {
                if (Members() is not {} index || !index.Exports.TryGetValue(export ?? member, out int decl)) return -1;
                int Local(int n) => index.Mutated.Contains(Text(n)) ? -1 : index.Locals.GetValueOrDefault(Text(n), -1);
                if (Kind(decl) is "identifier" or "type_identifier") decl = Local(decl);
                if (export == null) return MemberCallable(decl) ? decl : -1;
                bool isClass = Kind(decl) is "class" or "class_declaration";
                if (!isClass && Kind(decl) != "object") return -1;
                var keys = new HashSet<string>(StringComparer.Ordinal);
                int found = -1;
                foreach (int child in Children(isClass ? Field(decl, "body") : decl))
                {
                    if (Kind(child) == "spread_element") return -1;
                    if (isClass && !tree.Text(child).StartsWith("static "u8)) continue;
                    if (Kind(child) == "method_definition" && tree.Children(child).Any(n => Kind(n) is "get" or "set")) return -1;
                    int key = Kind(child) == "shorthand_property_identifier" ? child : Either(child, "key", "name");
                    if (key < 0) continue;
                    if (Kind(key) is not ("property_identifier" or "identifier" or "shorthand_property_identifier") || !keys.Add(Text(key))) return -1;
                    if (Text(key) != member) continue;
                    int value = Field(child, "value");
                    if (Kind(child) == "method_definition" || MemberCallable(value) || Kind(value) == "array") found = child;
                    else
                    {
                        int local = Local(Kind(child) == "shorthand_property_identifier" ? child : value);
                        if (MemberCallable(local)) found = local;
                    }
                }
                return found;
            }
        }
    }
}
