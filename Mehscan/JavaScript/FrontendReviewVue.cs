using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private sealed partial class FrontendFile
        {
            private FrontendFile? markup;
            private FrontendFile Markup => markup ??= new(path, source, new(Language.Html, source.Bytes));
            private int ChildKind(int n, string kind) => Children(n).FirstOrDefault(c => Kind(c) == kind, -1);
            private int TopBinding(string name) => Nodes(0).FirstOrDefault(n => Kind(n) == "variable_declarator" && Parent(Parent(n)) == 0 &&
                Text(Field(n, "name")) == name && Valid(n), -1);
            private int PropsMacro(int n)
            {
                int call = Field(n, "value");
                if (call < 0) call = ChildKind(n, "call_expression");
                if (Text(Field(call, "function")) == "withDefaults") call = Children(Field(call, "arguments")).FirstOrDefault(-1);
                return Kind(call) == "call_expression" && Text(Field(call, "function")) == "defineProps" ? call : -1;
            }
            private int TemplateScope(int node)
            {
                foreach (int ancestor in tree.Ancestors(node))
                    foreach (int tag in Children(ancestor).Where(n => Kind(n) is "start_tag" or "self_closing_tag"))
                        if (Children(tag).Where(n => Kind(n) == "attribute").Select(n => Text(ChildKind(n, "attribute_name")))
                            .Any(s => s == "v-for" || s.StartsWith("v-slot", StringComparison.Ordinal) || s.StartsWith('#'))) return tag;
                return -1;
            }

            internal HashSet<string> VueProps(string content, int offset, FrontendPacket packet)
            {
                var reads = new HashSet<string>(StringComparer.Ordinal);
                var html = Markup;
                int attribute = html.Nodes(0).FirstOrDefault(n => html.Kind(n) == "attribute" && html.Tree[n].Start == offset, -1);
                int scope = html.TemplateScope(attribute);
                if (scope >= 0)
                {
                    packet.Partial = true;
                    packet.Add(html, scope, "frontend_template_scope_context", "Vue template-local binding; producer requires review");
                    return reads;
                }
                var inspected = new List<int>();
                int binding = TopBinding(content);
                if (binding >= 0)
                {
                    packet.Add(this, binding, "frontend_output_producer_context", "Vue setup binding; updates require review");
                    int value = Field(binding, "value");
                    if (value >= 0) inspected.AddRange(Dependencies(value, packet, false, "frontend_output_dependency_context"));
                }
                return VueReadProps(content, inspected, packet);
            }

            internal HashSet<string> VueDomProps(List<JsonObject> facts, Location location, FrontendPacket packet)
            {
                var seeds = new List<int>();
                int Exact(Location loc) => Nodes(0).FirstOrDefault(n => tree[n].Start == loc.Start.ByteOffset && tree[n].End == loc.End.ByteOffset && Valid(n), -1);
                int operand = Exact(location);
                if (operand >= 0) seeds.Add(operand);
                foreach (var fact in facts.Where(f => V(f, "role").StartsWith("frontend_", StringComparison.Ordinal) && EvidencePath(f) == path))
                {
                    int node = Exact(fact["location"]!.Deserialize(OutputContext.Default.Location)!);
                    if (node < 0) continue;
                    packet.Existing.Add((this, node));
                    if (V(fact, "role") == "frontend_output_writer_context" && Either(node, "value", "right") is >= 0 and var rhs) seeds.Add(rhs);
                }
                return VueReadProps("", seeds.SelectMany(seed => Dependencies(seed, packet, false, "frontend_output_dependency_context")).ToList(), packet);
            }

            private HashSet<string> VueReadProps(string content, List<int> inspected, FrontendPacket packet)
            {
                var reads = new HashSet<string>(StringComparer.Ordinal);
                bool shadow = Nodes(0).Any(n => Kind(n) is ("variable_declarator" or "function_declaration") && Text(Field(n, "name")) is "defineProps" or "withDefaults") ||
                    Imports.SelectMany(Nodes).Any(n => Kind(n) == "identifier" && Text(n) is "defineProps" or "withDefaults");
                if (shadow) return reads;
                int props = Nodes(0).FirstOrDefault(n => Kind(n) == "variable_declarator" && Parent(Parent(n)) == 0 &&
                    Kind(Field(n, "name")) == "identifier" && Valid(n) && PropsMacro(n) >= 0, -1);
                if (props < 0) props = Children(0).FirstOrDefault(n => Kind(n) == "expression_statement" && Valid(n) && PropsMacro(n) >= 0, -1);
                if (props < 0) return reads;
                string owner = Text(Field(props, "name"));
                if (owner.Length > 0)
                {
                    foreach (int use in inspected.SelectMany(Nodes).Where(n => Kind(n) == "member_expression" && Text(Field(n, "object")) == owner &&
                        Kind(Field(n, "property")) == "property_identifier" && !ShadowedBefore(n, 0, owner))) reads.Add(Text(Field(use, "property")));
                    if (content.StartsWith(owner + ".", StringComparison.Ordinal) && JsIdentifier(content[(owner.Length + 1)..])) reads.Add(content[(owner.Length + 1)..]);
                }
                int macro = PropsMacro(props), generic = ChildKind(macro, "type_arguments");
                var typeNames = Nodes(generic).Where(n => Kind(n) == "type_identifier").Select(Text).ToHashSet();
                int[] types = Children(0).Where(n => Kind(n) is ("interface_declaration" or "type_alias_declaration") && typeNames.Contains(Text(Field(n,"name")))).ToArray();
                string head = content.Split('.')[0];
                if (JsIdentifier(head) && TopBinding(head) < 0)
                {
                    int arg = Children(Field(macro, "arguments")).FirstOrDefault(-1);
                    bool declared = Kind(arg) == "array" && Children(arg).Any(n => Kind(n) == "string" && Text(n).Trim('\'', '"') == head && !Text(n).Contains('\\'));
                    foreach (int container in types.Append(generic >= 0 ? generic : arg))
                        declared |= Nodes(container).Any(n => Kind(n) is ("property_signature" or "pair") && Text(Either(n, "name", "key")).Trim('\'', '"') == head &&
                            tree.Ancestors(n).TakeWhile(a => a != container).Count(a => Kind(a) is "object_type" or "object" or "interface_body") <= 1);
                    if (declared) reads.Add(head);
                }
                if (reads.Count == 0) return reads;
                packet.Add(this, props, "frontend_component_prop_context", "Vue defineProps binding; caller authority requires review");
                foreach (int type in types) packet.Add(this, type, "frontend_component_prop_type_context", "Vue props type", 2);
                return reads;
            }

            private static string Kebab(string name)
            {
                var text = new StringBuilder();
                for (int i = 0; i < name.Length; i++)
                {
                    if (i > 0 && char.IsAsciiLetterUpper(name[i])) text.Append('-');
                    text.Append(char.ToLowerInvariant(name[i]));
                }
                return text.ToString();
            }

            internal void VueCaller(string target, HashSet<string> props, FrontendPacket packet)
            {
                var aliases = new HashSet<string>(StringComparer.Ordinal);
                foreach (int import in Imports.Where(i => !tree.Text(i).StartsWith("import type "u8)))
                {
                    string module = Module(import);
                    if (!module.StartsWith('.') || !module.EndsWith(".vue", StringComparison.Ordinal) || module.Contains('\\') ||
                        System.IO.Path.GetFullPath(module, "/" + (System.IO.Path.GetDirectoryName(path) ?? "")).TrimStart('/') != target) continue;
                    string name = Text(ChildKind(ChildKind(import, "import_clause"), "identifier"));
                    if (name.Length != 0) { aliases.Add(name); aliases.Add(Kebab(name)); }
                }
                if (aliases.Count == 0) return;
                var html = Markup;
                var templates = html.Children(0).Where(n => html.Text(html.ChildKind(html.ChildKind(n, "start_tag"), "tag_name")).Equals("template", StringComparison.OrdinalIgnoreCase)).ToArray();
                if (templates is not [int template]) return;
                string Attr(int attr) => html.Text(html.ChildKind(attr, "attribute_name"));
                if (html.Children(html.ChildKind(template,"start_tag")).Any(n => html.Kind(n) == "attribute" && Attr(n) is "lang" or "src")) return;
                foreach (int tag in html.Nodes(template).Where(n => html.Kind(n) is ("self_closing_tag" or "start_tag") && aliases.Contains(html.Text(html.ChildKind(n, "tag_name")))))
                {
                    var attrs = html.Children(tag).Where(n => html.Kind(n) == "attribute").ToArray();
                    bool spread = attrs.Any(a => Attr(a) == "v-bind" || Attr(a).StartsWith("v-bind:[", StringComparison.Ordinal));
                    var relevant = attrs.Where(a =>
                    {
                        string key = Attr(a);
                        key = key.StartsWith(':') ? key[1..] : key.StartsWith("v-bind:", StringComparison.Ordinal) ? key[7..] : key.StartsWith("v-model:", StringComparison.Ordinal) ? key[8..] : key;
                        return props.Any(p => key == p || key == Kebab(p) || key == "v-model" && p == "modelValue");
                    }).ToArray();
                    if (!spread && relevant.Length == 0) continue;
                    int scope = html.TemplateScope(tag);
                    packet.Partial |= spread || !html.Valid(0) || !Valid(0) || scope >= 0;
                    if (!packet.Add(html, tag, "frontend_prop_caller_context", "directly imported Vue child; prop authority and updates require review", 2)) continue;
                    if (scope >= 0) packet.Add(html, scope, "frontend_template_scope_context", "caller template-local binding; collection/slot authority requires review");
                    if (spread || scope >= 0) continue;
                    foreach (int attr in relevant.Where(a => Attr(a).StartsWith(':') || Attr(a).StartsWith("v-bind:", StringComparison.Ordinal) || Attr(a).StartsWith("v-model", StringComparison.Ordinal)))
                    {
                        int value = html.Nodes(attr).FirstOrDefault(n => html.Kind(n) == "attribute_value", -1);
                        int binding = TopBinding(html.Text(value));
                        if (binding >= 0) packet.Add(this, binding, "frontend_prop_producer_context", "caller setup binding; updates require review", 4);
                    }
                }
            }
        }
    }
}
