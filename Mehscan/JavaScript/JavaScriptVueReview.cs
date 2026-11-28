using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private readonly Dictionary<string, SyntaxTree> vueReviewScripts = [];

        private bool AddVueDomFacts(List<JsonObject> facts, JsonObject anchor)
        {
            string path = EvidencePath(anchor), id = V(anchor, "id");
            if (!Tagged(anchor, "vue-dom-ref") || !path.EndsWith(".vue", StringComparison.Ordinal)) return false;
            var source = sources[path];
            if (!vueReviewScripts.TryGetValue(path, out var tree))
            {
                var component = new VueSfc(path, source);
                vueReviewScripts[path] = tree = new(component.Language, component.Script);
            }
            const string navigation = "bounded Vue operand/writer navigation; reaching values and controls require review 1";
            const string domRef = "bounded Vue native template ref navigation; input trust and controls require review 1";
            var packet = new List<JsonObject>();
            string Text(int n) => Encoding.UTF8.GetString(tree.Text(n));
            bool Small(int n) => tree[n].End - tree[n].Start <= 2048 && !tree[n].HasError && !tree[n].Missing;
            void Add(int n, string role, string symbol)
            {
                var location = JsonSerializer.SerializeToNode(source.Locate(tree[n].Start, tree[n].End), OutputContext.Default.Location)!;
                packet.Add(NeighborhoodFact(role, symbol, location, ReviewNameIndex.Redact(symbol, Text(n)), "ast", navigation, id));
            }
            void Capture(string name, string role)
            {
                if (anchor["captures"]?[name] is JsonObject capture && Str(capture["text"]) is {} excerpt && Encoding.UTF8.GetByteCount(excerpt) <= 2048)
                    packet.Add(NeighborhoodFact(role, "Vue native DOM ref", Copy(capture["location"])!, excerpt, "ast", domRef, id));
            }
            Capture("vue_dom_ref_template", "frontend_dom_ref_template_context");
            Capture("vue_dom_ref_declaration", "frontend_dom_ref_declaration_context");
            bool partial = false;
            if (anchor["captures"]?["content"]?["location"]?.Deserialize(OutputContext.Default.Location) is {} operand)
            {
                int node = Enumerable.Range(1, tree.Count - 1).FirstOrDefault(n => tree[n].Start == operand.Start.ByteOffset &&
                    tree[n].End == operand.End.ByteOffset && !tree[n].HasError && !tree[n].Missing, -1);
                if (node >= 0 && Small(node)) Add(node, "frontend_output_producer_context", "HTML operand");
                int Owner(int n) => tree.Ancestors(n).FirstOrDefault(i => tree.KindName(i) is "function_declaration" or "arrow_function" or "function_expression", -1);
                if (node >= 0 && tree.KindName(node) == "identifier" && Owner(node) is var owner && owner >= 0)
                {
                    int writers = 0;
                    for (int i = owner + 1; i < node; i++)
                    {
                        int lhs = tree.KindName(i) switch
                        {
                            "variable_declarator" => tree.Field(i, "name"),
                            "assignment_expression" or "augmented_assignment_expression" => tree.Field(i, "left"),
                            _ => -1
                        };
                        if (lhs < 0 || !Small(i) || !tree.Text(lhs).SequenceEqual(tree.Text(node)) || Owner(i) != owner) continue;
                        if (++writers > 3) { partial = true; break; }
                        Add(i, "frontend_output_writer_context", "candidate operand writer; branches and later changes require review");
                    }
                }
            }
            var used = new HashSet<int>();
            foreach (var fact in packet.ToArray())
            {
                if (used.Count == 4) break;
                string excerpt = V(fact, "excerpt");
                foreach (int import in tree.Children(0))
                {
                    if (tree.KindName(import) != "import_statement" || !Small(import) || used.Contains(import)) continue;
                    if (!Enumerable.Range(import + 1, tree[import].Next - import - 1)
                        .Any(i => tree.KindName(i) == "identifier" && MentionsIdentifier(excerpt, Text(i)))) continue;
                    Add(import, "frontend_import_binding_context", "Vue/helper import");
                    used.Add(import);
                    if (used.Count == 4) break;
                }
            }
            facts.AddRange(packet);
            return partial;
        }

        internal static bool MentionsIdentifier(string text, string name)
        {
            static bool Word(char c) => c == '_' || char.IsLetterOrDigit(c);
            for (int start = 0; start < text.Length;)
            {
                int found = text.IndexOf(name, start, StringComparison.Ordinal);
                if (found < 0 || name.Length == 0) return false;
                start = found + name.Length;
                if ((found == 0 || !Word(text[found - 1])) && (start == text.Length || !Word(text[start]))) return true;
            }
            return false;
        }
    }
}
