using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private sealed partial class FrontendFile
        {
            private bool ShadowedBefore(int use, int owner, string name)
            {
                declarations ??= IndexDeclarations();
                return tree.Ancestors(use).TakeWhile(n => n != owner).Any(n =>
                    Callable(n) && NameIn(Either(n, "parameters", "parameter"), name) || Kind(n) == "statement_block" && declarations[(n, name)].Any());
            }

            internal PropContract? Contract(int operand, List<int> inputs, FrontendPacket packet)
            {
                int owner = tree.Ancestors(operand).TakeWhile(n => Kind(n) is not ("class" or "class_declaration")).LastOrDefault(Callable, -1);
                if (!Valid(owner) || tree.Ancestors(owner).Any(n => Callable(n) || Kind(n) is "class_declaration" or "ERROR")) return null;
                int binding = owner;
                var wrappers = new List<int>();
                if (Kind(owner) != "function_declaration")
                {
                    int value = owner;
                    while (Kind(Parent(value)) == "arguments")
                    {
                        if (wrappers.Count == 2 || Children(Parent(value)).FirstOrDefault(-1) != value) return null;
                        value = Parent(Parent(value));
                        int callee = Field(value, "function");
                        if (!ReactApi(callee, "memo", "forwardRef")) return null;
                        wrappers.Add(callee);
                    }
                    binding = Parent(value);
                    if (Kind(binding) != "variable_declarator" || Field(binding, "value") != value || !IsConst(binding)) return null;
                }
                string name = Text(Field(binding, "name"));
                if (name.Length == 0 || !char.IsAsciiLetterUpper(name[0]) || Kind(Field(binding, "name")) != "identifier") return null;
                int parameter = Children(Field(owner, "parameters")).FirstOrDefault(Field(owner, "parameter"));
                if (parameter < 0 || Field(parameter, "value") >= 0) return null;
                int pattern = Either(parameter, "pattern", "name");
                if (pattern < 0) pattern = parameter;
                var reads = new SortedSet<(string Prop, string Local)>(Comparer<(string Prop, string Local)>.Create((x, y) =>
                {
                    int order = StringComparer.Ordinal.Compare(x.Prop, y.Prop);
                    return order == 0 ? StringComparer.Ordinal.Compare(x.Local, y.Local) : order;
                }));
                if (Kind(pattern) == "identifier")
                {
                    string obj = Text(pattern);
                    foreach (int read in inputs.SelectMany(Nodes).Where(n => Kind(n) == "member_expression" && Text(Field(n, "object")) == obj))
                        if (!ShadowedBefore(read, owner, obj) && Kind(Field(read, "property")) == "property_identifier") reads.Add((Text(Field(read, "property")), obj));
                }
                else if (Kind(pattern) == "object_pattern")
                {
                    foreach (int part in Children(pattern))
                    {
                        int key = part, local = part;
                        if (Kind(part) == "pair_pattern")
                        {
                            key = Field(part, "key"); local = Field(part, "value");
                            if (Kind(key) != "property_identifier" || Kind(local) != "identifier") continue;
                        }
                        else if (Kind(part) != "shorthand_property_identifier_pattern") continue;
                        string localName = Text(local);
                        if (inputs.SelectMany(Nodes).Any(n => IdentifierRead(n) && Text(n) == localName && !ShadowedBefore(n, owner, localName)))
                            reads.Add((Text(key), localName));
                    }
                }
                if (reads.Count == 0) return null;
                string expression = Text(operand);
                foreach (int write in Nodes(owner).Where(n => Kind(n) is "assignment_expression" or "augmented_assignment_expression" or "update_expression"))
                {
                    string lhs = Text(Either(write, "left", "argument"));
                    if (lhs == expression || reads.Any(r => r.Local == lhs || r.Local + "." + r.Prop == lhs)) return null;
                }
                packet.Partial |= reads.Count > 3;
                var exportNames = new HashSet<string>(StringComparer.Ordinal);
                bool defaultExport = false;
                foreach (int export in Children(0).Where(n => Kind(n) == "export_statement" && Field(n, "source") < 0))
                {
                    bool isDefault = tree.Children(export).Any(n => Kind(n) == "default");
                    if (Contains(export, binding)) { if (isDefault) defaultExport = true; else exportNames.Add(name); }
                    if (isDefault && Text(Field(export, "value")) == name) defaultExport = true;
                    foreach (int spec in Nodes(export).Where(n => Kind(n) == "export_specifier" && Text(Field(n, "name")) == name))
                        exportNames.Add(Text(Either(spec, "alias", "name")));
                }
                var contract = new PropContract(name, reads.Take(3).Select(x => x.Prop).Distinct().ToArray(), exportNames, defaultExport);
                packet.Add(this, parameter, "frontend_component_prop_context", contract.Symbol);
                foreach (int callee in wrappers) packet.Add(this, callee, "frontend_component_wrapper_context", "React component wrapper; not an HTML control");
                var types = Nodes(parameter).Where(n => Kind(n) == "type_identifier").Select(Text).ToHashSet(StringComparer.Ordinal);
                foreach (int decl in Nodes(0).Where(n => Kind(n) is ("interface_declaration" or "type_alias_declaration") &&
                    types.Contains(Text(Field(n, "name"))) && tree.Ancestors(n).All(a => Kind(a) is "program" or "export_statement")))
                    packet.Add(this, decl, "frontend_component_prop_type_context", "local props type; input trust requires review", 2);
                return contract;
            }

            internal void Callers(PropContract contract, string target, FrontendPacket packet, IReadOnlyDictionary<string, SourceFile> files)
            {
                var aliases = new HashSet<string>(StringComparer.Ordinal);
                if (path == target)
                {
                    if (!Written(contract.Name)) aliases.Add(contract.Name);
                }
                else
                {
                    foreach (int import in Imports)
                    {
                        string spec = Module(import);
                        if (!spec.StartsWith('.') || ResolveRelative(path, spec, files) != target) continue;
                        foreach (int part in Nodes(import))
                        {
                            if (Kind(part) == "import_specifier" && contract.Names.Contains(Text(Field(part, "name"))))
                                aliases.Add(Text(Either(part, "alias", "name")));
                            if (contract.Default && Kind(part) == "identifier" && Kind(Parent(part)) == "import_clause") aliases.Add(Text(part));
                        }
                    }
                }
                if (aliases.Count == 0) return;
                foreach (int element in Nodes(0).Where(n => Kind(n) is "jsx_opening_element" or "jsx_self_closing_element"))
                {
                    string name = Text(Field(element, "name"));
                    if (!aliases.Contains(name) || !Valid(element) || tree.Ancestors(element).Any(a => Kind(a) == "ERROR") || Shadowed(element, name)) continue;
                    var attrs = Children(element).Where(n => Kind(n) == "jsx_attribute").ToLookup(n => Text(Children(n).FirstOrDefault(-1)));
                    bool spread = Children(element).Any(n => Kind(n) == "jsx_expression");
                    if (!spread && !contract.Props.Any(attrs.Contains)) continue;
                    packet.Partial |= !Valid(0);
                    if (!packet.Add(this, element, "frontend_prop_caller_context", contract.Symbol, 2)) continue;
                    packet.Partial |= spread || contract.Props.Any(p => attrs[p].Count() != 1);
                    if (spread) { Collection(element, packet); continue; }
                    foreach (string prop in contract.Props)
                    {
                        if (attrs[prop].ToArray() is not [int attr]) continue;
                        int value = Children(attr).Skip(1).FirstOrDefault(-1);
                        if (value < 0)
                        {
                            if (contract.Props.Length > 1) packet.Add(this, attr, "frontend_prop_value_context", contract.Name + "." + prop);
                            continue;
                        }
                        int expr = Kind(value) == "jsx_expression" ? Children(value).FirstOrDefault(-1) : value;
                        if (expr < 0) { packet.Partial = true; continue; }
                        if (contract.Props.Length > 1) packet.Add(this, expr, "frontend_prop_value_context", contract.Name + "." + prop);
                        Dependencies(expr, packet, output: false);
                    }
                }
            }

            private void Collection(int element, FrontendPacket packet)
            {
                int callback = tree.Ancestors(element).FirstOrDefault(Callable, -1), args = Parent(callback), call = Parent(args);
                int callee = Field(call, "function"), receiver = Field(callee, "object");
                if (Kind(args) != "arguments" || Kind(call) != "call_expression" || Kind(callee) != "member_expression" || Text(Field(callee, "property")) != "map" || receiver < 0) return;
                if (!Valid(receiver)) { packet.Partial = true; return; }
                if (packet.Add(this, receiver, "frontend_collection_producer_context", "enclosing map receiver; spread fields and callback semantics require review", 2))
                    Dependencies(receiver, packet, output: false);
            }
        }

        private static string? ResolveRelative(string from, string spec, IReadOnlyDictionary<string, SourceFile> files)
        {
            string root = System.IO.Path.GetDirectoryName(from) ?? "";
            string candidate = System.IO.Path.GetFullPath(System.IO.Path.Combine(root, spec), "/").TrimStart('/');
            return ResolveFrontendFile(candidate, files);
        }

        internal static string? ResolveFrontendFile(string candidate, IReadOnlyDictionary<string, SourceFile> files)
        {
            if (files.TryGetValue(candidate, out var file) && JavaScriptAnalysis.Supports(file.Language)) return candidate;
            foreach (string suffix in new[] { "", "/index" })
                foreach (string extension in new[] { ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts" })
                    if (files.ContainsKey(candidate + suffix + extension)) return candidate + suffix + extension;
            return null;
        }
    }
}
