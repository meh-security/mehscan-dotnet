using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private static Location? ResourceOperation(JsonObject item) =>
            V(item, "capability") != "resource_access" ? null : Objects(item["context"]?["operand_facts"])
                .FirstOrDefault(f => V(f, "role") == "resource_operation" && V(f, "value") == "local_callable_context")?["location"]?.Deserialize(OutputContext.Default.Location);

        private bool AddLocalControls(List<JsonObject> facts, JsonObject anchor, JsonObject[] items)
        {
            if (items.Any(e => V(e, "capability") == "resource_access")) return false;
            var locations = new List<Location> { anchor["location"]!.Deserialize(OutputContext.Default.Location)! };
            foreach (var e in items)
                foreach (var field in e["captures"] as JsonObject ?? [])
                    if (field.Key.EndsWith("_definition", StringComparison.Ordinal) && field.Value?["location"]?.Deserialize(OutputContext.Default.Location) is {} location)
                        locations.Add(location);
            int first = facts.Count;
            bool cut = false;
            for (int i = 0; i < locations.Count; i++)
            {
                var loc = locations[i];
                if (!input.Files.TryGetValue(loc.Path, out var f) || FrontendDocument(f) is not {} file) continue;
                if (i == 0) loc = file.CallableLocation(loc) ?? loc;
                cut |= file.LocalFacts(loc, facts, Math.Max(0, 2 - (facts.Count - first)));
            }
            return cut;
        }

        private sealed partial class FrontendFile
        {
            private (int Call, int Definition, string Name)[]? localCalls;
            private int[]? owners;
            private (int Call, int Definition, string Name)[] LocalCalls()
            {
                if (localCalls != null) return localCalls;
                if (!CanLinkCalls) return localCalls = [];
                var defs = new Dictionary<string, List<(int Definition, int Scope)>>(StringComparer.Ordinal);
                var blocked = new HashSet<string>(StringComparer.Ordinal);
                void Block(int node) => blocked.UnionWith(Nodes(node).Where(n => Kind(n) is "identifier" or "shorthand_property_identifier_pattern").Select(Text));
                foreach (int n in Nodes(0))
                {
                    string kind = Kind(n);
                    if (MemberCallable(n) || kind == "method_definition") Block(Either(n, "parameters", "parameter"));
                    switch (kind)
                    {
                        case "variable_declarator" or "function_declaration" or "generator_function_declaration":
                            int name = Field(n, "name");
                            if (Kind(name) != "identifier" || kind == "variable_declarator" && (!IsConst(n) || !MemberCallable(Field(n, "value")))) { Block(name); break; }
                            int scope = tree.Ancestors(n).FirstOrDefault(i => Kind(i) is "program" or "statement_block" or "switch_body", -1);
                            if (scope >= 0)
                            {
                                if (!defs.TryGetValue(Text(name), out var rows)) defs[Text(name)] = rows = [];
                                rows.Add((n, scope));
                            }
                            break;
                        case "assignment_expression" or "augmented_assignment_expression":
                            int left = Field(n, "left");
                            if (Kind(left) is not ("member_expression" or "subscript_expression")) Block(left);
                            break;
                        case "update_expression": Block(Field(n, "argument")); break;
                        case "import_statement": Block(n); break;
                        case "class_declaration" or "class" or "function_expression" or "generator_function": Block(Field(n, "name")); break;
                        case "catch_clause": Block(Field(n, "parameter")); break;
                    }
                }
                var result = new List<(int, int, string)>();
                foreach (int call in Calls)
                {
                    int callee = Field(call, "function");
                    if (Kind(callee) != "identifier" || blocked.Contains(Text(callee)) || !defs.TryGetValue(Text(callee), out var rows) ||
                        rows is not [var target] || !Contains(target.Scope, call)) continue;
                    result.Add((call, target.Definition, Text(callee)));
                }
                return localCalls = [.. result];
            }

            internal Location? CallableLocation(Location anchor)
            {
                owners ??= Nodes(0).Where(n => MemberCallable(n) || Kind(n) == "method_definition").ToArray();
                int owner = owners.LastOrDefault(n => tree[n].Start <= anchor.Start.ByteOffset && tree[n].End >= anchor.End.ByteOffset, -1);
                return owner < 0 ? null : source.Locate(tree[owner].Start, tree[owner].End);
            }

            internal bool LocalFacts(Location range, List<JsonObject> facts, int limit)
            {
                var seen = new HashSet<int>();
                int count = 0;
                foreach (var (call, def, name) in LocalCalls())
                {
                    if (tree[call].Start < range.Start.ByteOffset || tree[call].End > range.End.ByteOffset || !seen.Add(def)) continue;
                    int start = tree[def].Start, end = tree[def].End;
                    if (facts.Any(f => EvidencePath(f) == path && Num(f["location"]!["start"]!["byte_offset"]) <= (ulong)start &&
                        Num(f["location"]!["end"]!["byte_offset"]) >= (ulong)end)) continue;
                    if (count++ >= limit) return true;
                    var bytes = source.Bytes.AsSpan(start, end - start);
                    int lines = 0, length = 0;
                    while (length < bytes.Length && length < 65536 && lines < 40) if (bytes[length++] == 10) lines++;
                    while (length < bytes.Length && (bytes[length] & 0xc0) == 0x80) length--;
                    bool cut = length != bytes.Length;
                    var match = source.Match(start, start + length, false);
                    facts.Add(NeighborhoodFact("helper_definition_context", name,
                        JsonSerializer.SerializeToNode(match.Location, OutputContext.Default.Location)!, ReviewNameIndex.Redact(name, match.Text), "ast",
                        "direct identifier call with unique stable same-file lexical binding; target context, not execution or authorization proof 1"));
                    if (cut) return true;
                }
                return false;
            }
        }
    }
}
