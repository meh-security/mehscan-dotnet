using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private bool AddAngularFacts(List<JsonObject> facts, IEnumerable<string> paths, JsonObject anchor, int limit, JsonObject[]? pathEvidence = null)
        {
            var eligible = paths.Distinct().ToHashSet(StringComparer.Ordinal);
            var relevant = facts.Where(f => eligible.Contains(EvidencePath(f)) && V(f, "excerpt").Contains("bypassSecurityTrust", StringComparison.Ordinal)).ToLookup(EvidencePath);
            if (relevant.Count == 0) return false;
            angularRegistry ??= input.Files.Values.Where(f => JavaScriptAnalysis.Supports(f.Language) && new FileInfo(f.FullPath).Length <= 512 * 1024 && CallerTextMatches(f, ["@angular/core"]))
                .OrderBy(f => f.Relative, ChangedSnapshot.PathOrder).Select(FrontendDocument).OfType<FrontendFile>().SelectMany(f => f.AngularDeclarations()).ToList();
            var packet = new AngularPacket(limit);
            var location = anchor["location"]!.Deserialize(OutputContext.Default.Location)!;
            var selected = pathEvidence == null ? null : ReviewNameIndex.EvidenceMemberFields(pathEvidence);
            if (selected != null && sources.TryGetValue(location.Path, out var source))
            {
                var prefix = source.Bytes.AsSpan(0, location.Start.ByteOffset);
                prefix = prefix[(prefix.LastIndexOf((byte)'\n') + 1)..];
                string before = System.Text.Encoding.UTF8.GetString(prefix).TrimEnd();
                if (before.EndsWith('=') && !before.EndsWith("==") && !before.EndsWith("!=") && !before.EndsWith(">=") && !before.EndsWith("<="))
                {
                    var lhs = before.AsSpan(0, before.Length - 1).TrimEnd();
                    int first = lhs.Length;
                    while (first > 0 && (char.IsAsciiLetterOrDigit(lhs[first - 1]) || lhs[first - 1] is '_' or '$')) first--;
                    if (first < lhs.Length) selected.Add(lhs[first..].ToString());
                }
            }
            foreach (var group in relevant)
            {
                bool matched = false;
                foreach (var decl in angularRegistry.Where(d => d.File.Path == group.Key && d.Kind != "NgModule"))
                {
                    var f = decl.File;
                    var calls = decl.Members.Where(n => f.Kind(n) == "call_expression" && f.Text(f.Field(f.Field(n, "function"), "property")).StartsWith("bypassSecurityTrust", StringComparison.Ordinal) &&
                        f.Path == location.Path && f.Tree[n].Start < location.End.ByteOffset && location.Start.ByteOffset < f.Tree[n].End &&
                        group.Any(g => Num(g["location"]!["start"]!["byte_offset"]) <= (ulong)f.Tree[n].Start && Num(g["location"]!["end"]!["byte_offset"]) >= (ulong)f.Tree[n].End)).ToArray();
                    if (calls.Length == 0) continue;
                    matched = true;
                    packet.Partial |= decl.Partial;
                    packet.Add(decl.Metadata);
                    if (decl.Kind == "Pipe") { AngularPipeConsumers(decl, packet); continue; }
                    var names = new SortedSet<string>(StringComparer.Ordinal);
                    var scopes = new HashSet<int>();
                    foreach (int call in calls)
                    {
                        int scope = f.Tree.Ancestors(call).FirstOrDefault(n => f.Kind(n) is "method_definition" or "arrow_function" or "function_expression", -1);
                        if (scope >= 0) scopes.Add(scope);
                        foreach (int parent in f.Tree.Ancestors(call).TakeWhile(n => n != decl.Owner))
                        {
                            int name = f.Kind(parent) switch
                            {
                                "assignment_expression" => AngularAssignmentName(f, parent),
                                "pair" => f.Field(parent, "key"), "variable_declarator" or "public_field_definition" => f.Field(parent, "name"),
                                "return_statement" => f.Kind(scope) == "method_definition" ? f.Field(scope, "name") : -1,
                                _ => -1
                            };
                            if (name < 0) continue;
                            if (JsIdentifier(f.Text(name)) && (f.Kind(parent) == "return_statement" || selected is not { Count: > 0 } || selected.Contains(f.Text(name)))) names.Add(f.Text(name));
                            break;
                        }
                    }
                    var originals = names.ToArray();
                    int renames = 0;
                    foreach (int n in decl.Members.Where(n => f.Kind(n) is ("pair" or "assignment_expression") && scopes.Any(s => f.Contains(s, n))))
                    {
                        bool pair = f.Kind(n) == "pair";
                        string key = f.Text(pair ? f.Field(n, "key") : AngularAssignmentName(f, n)), value = f.Text(f.Field(n, pair ? "value" : "right"));
                        if (!JsIdentifier(key) || originals.Contains(key) || !originals.Any(name => AngularMentions(value, name))) continue;
                        names.Add(key);
                        if (renames++ < 2) packet.Add(new(f, n, "frontend_value_handoff_context", key));
                    }
                    if (names.Count == 0) packet.Partial = true;
                    else AngularRender(decl, names, null, 0, packet);
                }
                packet.Partial |= !matched;
            }
            facts.AddRange(packet.Facts);
            return packet.Partial;
        }

        private static int AngularAssignmentName(FrontendFile f, int node)
        {
            int left = f.Field(node, "left");
            return f.Kind(left) == "identifier" ? left : f.Field(left, "property");
        }
        private static bool AngularMentions(string expression, string name)
        {
            if (!expression.Contains(name, StringComparison.Ordinal)) return false;
            if (expression.IndexOfAny(['\'', '"', '\x60']) >= 0)
                expression = AngularExpressionTokens().Replace(expression, m => m.Value[0] is '\'' or '"' or '\x60' ? " " : m.Value);
            return MentionsIdentifier(expression, name);
        }

        private static void AngularTransform(AngularDecl decl, string name, AngularPacket packet)
        {
            var f = decl.File;
            int method = decl.Members.FirstOrDefault(n => f.Kind(n) == "method_definition" && f.Text(f.Field(n, "name")) == "transform", -1);
            if (method < 0) packet.Partial = true;
            else packet.Add(new(f, method, "frontend_pipe_implementation_context", name));
        }

        private void AngularPipeConsumers(AngularDecl pipe, AngularPacket packet)
        {
            if (pipe.File.AngularLiteral(pipe.Property("name")) is not {} name) { packet.Partial = true; return; }
            AngularTransform(pipe, name, packet);
            int count = 0;
            foreach (var parent in angularRegistry!.Where(d => d.Kind == "Component"))
            {
                var visible = AngularVisible(parent);
                var matched = visible.Where(l => l.Target.Kind == "Pipe" && l.Target.File.AngularLiteral(l.Target.Property("name")) == name).ToArray();
                if (!matched.Any(l => l.Target == pipe)) continue;
                if (matched.Length != 1 || Template(parent) is not {} template) { packet.Partial = true; continue; }
                foreach (var b in template.Bindings.Where(b => b.Output && b.Pipes.Contains(name)))
                {
                    if (count++ == 2) { packet.Partial = true; return; }
                    foreach (var proof in matched[0].Proof) packet.Add(proof);
                    packet.Partial |= parent.Partial;
                    packet.Add(parent.Metadata);
                    if (template.Producer != null) packet.Add(template.Producer);
                    packet.Add(b.Match, "frontend_pipe_consumer_context", name);
                    AngularPipeControls(visible, b, pipe, packet);
                }
            }
            packet.Partial |= count == 0;
        }

        private static void AngularPipeControls(List<AngularLink> visible, AngularBinding binding, AngularDecl? skip, AngularPacket packet)
        {
            foreach (string name in binding.Pipes.Distinct().Order(StringComparer.Ordinal).Take(2))
            {
                var matches = visible.Where(l => l.Target.Kind == "Pipe" && l.Target.File.AngularLiteral(l.Target.Property("name")) == name).Take(2).ToArray();
                if (matches is not [var link]) { packet.Partial |= matches.Length > 1; continue; }
                if (link.Target == skip) continue;
                foreach (var proof in link.Proof) packet.Add(proof);
                packet.Add(link.Target.Metadata);
                AngularTransform(link.Target, name, packet);
            }
        }

        private void AngularRender(AngularDecl decl, SortedSet<string> original, string? inputName, int depth, AngularPacket packet)
        {
            var names = new SortedSet<string>(original, StringComparer.Ordinal);
            bool found = AngularHosts(decl, names, packet);
            if (Template(decl) is not {} template) { packet.Partial |= !found; return; }
            if (template.Producer != null) packet.Add(template.Producer);
            var roots = new HashSet<string>(StringComparer.Ordinal);
            if (inputName != null) roots.Add(inputName);
            foreach (var alias in template.Aliases.Where(a => (inputName == null ? names.AsEnumerable() : roots).Any(n => AngularMentions(a.Expression, n))).ToArray())
            {
                if (inputName == null || original.Contains(inputName)) names.Add(alias.Name);
                roots.Add(alias.Name);
                packet.Add(alias.Match, "frontend_template_alias_context", alias.Name);
            }
            var visible = AngularVisible(decl);
            var children = visible.Where(l => l.Target.Kind == "Component").ToArray();
            foreach (var b in template.Bindings.Where(b => b.Output))
            {
                string? name = names.FirstOrDefault(n => AngularMentions(b.Expression, n));
                if (name == null || inputName != null && !roots.Any(n => AngularMentions(b.Expression, n)) ||
                    children.Any(l => l.Target.File.AngularLiteral(l.Target.Property("selector")) == b.Tag)) continue;
                found = true;
                packet.Add(b.Match, "frontend_template_binding_context", name);
                AngularPipeControls(visible, b, null, packet);
            }
            if (!found && depth < 2)
            {
                var registration = new List<AngularProof>();
                foreach (var link in children)
                {
                    var child = link.Target;
                    string? selector = child.File.AngularLiteral(child.Property("selector"));
                    foreach (var b in template.Bindings.Where(b => b.Tag == selector))
                        foreach (var member in AngularInputs(child).Where(m => m.Alias == b.Property.Trim('(', ')')))
                        {
                            if (Template(child) is not {} childTemplate) continue;
                            bool direct = names.Any(n => AngularMentions(b.Expression, n));
                            var childRoots = new HashSet<string>(StringComparer.Ordinal) { member.Name };
                            foreach (var alias in childTemplate.Aliases.Where(a => AngularMentions(a.Expression, member.Name))) childRoots.Add(alias.Name);
                            if (!direct && !childTemplate.Bindings.Any(x => childRoots.Any(r => AngularMentions(x.Expression, r)) && names.Any(n => AngularMentions(x.Expression, n))) &&
                                !AngularDialogCalls(child).Any(call => child.File.Text(call).Contains("data:") && names.Concat(childRoots).Any(n => AngularMentions(child.File.Text(call), n)))) continue;
                            packet.Add(b.Match, "frontend_component_handoff_context", member.Alias);
                            packet.Add(member.Proof);
                            packet.Partial |= child.Partial;
                            AngularRender(child, direct ? new([member.Name], StringComparer.Ordinal) : names, member.Name, depth + 1, packet);
                            registration.AddRange(link.Proof);
                            registration.Add(child.Metadata);
                            found = true;
                        }
                }
                AngularDialogs(decl, names, roots, packet);
                foreach (var proof in registration) packet.Add(proof);
            }
            packet.Partial |= !found;
        }
        private static IEnumerable<(string Name, string Alias, AngularProof Proof)> AngularInputs(AngularDecl d)
        {
            var f = d.File;
            foreach (int field in d.Members.Where(n => f.Kind(n) is "public_field_definition" or "method_definition"))
            {
                string name = f.Text(f.Field(field, "name"));
                foreach (int call in f.Children(field).Where(n => f.Kind(n) == "decorator").SelectMany(f.Children).Append(f.Field(field, "value")))
                {
                    if (f.Kind(call) != "call_expression") continue;
                    string callee = f.Text(f.Field(call, "function"));
                    bool required = callee.EndsWith(".required", StringComparison.Ordinal);
                    string? api = f.AngularImported(required ? callee[..^9] : callee);
                    if (api is not ("input" or "model" or "Input")) continue;
                    int arg = f.Children(f.Field(call, "arguments")).Skip(required || api == "Input" ? 0 : 1).FirstOrDefault(-1);
                    string? alias = name;
                    if (arg >= 0)
                    {
                        if (f.Kind(arg) != "object") alias = api == "Input" ? f.AngularLiteral(arg) : null;
                        else
                        {
                            var properties = f.Children(arg).ToArray();
                            if (properties.Any(n => f.Kind(n) != "pair" || f.Kind(f.Field(n, "key")) == "computed_property_name")) continue;
                            var options = properties.Where(n => f.Text(f.Field(n, "key")).Trim('\'', '"') == "alias").ToArray();
                            alias = options switch { [] => name, [int option] => f.AngularLiteral(f.Field(option, "value")), _ => null };
                        }
                    }
                    if (alias != null) yield return (name, alias, new(f, field, "frontend_component_input_context", name));
                }
            }
            foreach (int node in f.Children(d.Property("inputs")))
                if (f.AngularLiteral(node) is {} spec)
                {
                    var parts = spec.Split(':', 2, StringSplitOptions.TrimEntries);
                    if (parts.All(JsIdentifier)) yield return (parts[0], parts[^1], new(f, node, "frontend_component_input_context", parts[0]));
                }
        }
        private static bool AngularHosts(AngularDecl d, SortedSet<string> names, AngularPacket packet)
        {
            bool found = false;
            var f = d.File;
            void Add(int node, string? prop)
            {
                if (prop != null && AngularBinding.IsOutput(prop))
                { found = true; packet.Add(new(f, node, "frontend_host_binding_context", prop)); }
            }
            foreach (int pair in f.Children(d.Property("host")))
                if (f.AngularLiteral(f.Field(pair, "value")) is {} expr && names.Any(n => AngularMentions(expr, n)))
                    Add(pair, f.AngularLiteral(f.Field(pair, "key"))?.Trim('[', ']'));
            foreach (int field in d.Members.Where(n => f.Kind(n) is ("public_field_definition" or "method_definition") && names.Contains(f.Text(f.Field(n, "name")))))
                foreach (int call in f.Children(field).Where(n => f.Kind(n) == "decorator").SelectMany(f.Children))
                    if (f.AngularImported(f.Text(f.Field(call, "function"))) == "HostBinding")
                        Add(field, f.AngularLiteral(f.Children(f.Field(call, "arguments")).FirstOrDefault(-1)));
            return found;
        }

        private static IEnumerable<(int Node, string Name)> AngularInjections(AngularDecl d, string token)
        {
            var f = d.File;
            foreach (int field in d.Members.Where(n => f.Kind(n) is "public_field_definition" or "required_parameter" or "optional_parameter"))
            {
                int name = f.Field(field, "name");
                if (name < 0) name = f.Field(field, "pattern");
                bool parameter = f.Kind(field) != "public_field_definition";
                if (parameter && (!f.Children(field).Any(n => f.Kind(n) == "accessibility_modifier" || f.Text(n) == "readonly") ||
                    !f.Tree.Ancestors(field).Any(n => f.Kind(n) == "method_definition" && f.Text(f.Field(n, "name")) == "constructor"))) continue;
                bool matched = parameter && token == "MatDialog" && f.AngularImported(f.Text(f.Field(field, "type")).TrimStart(':').Trim(), "@angular/material/dialog") == token;
                foreach (int call in f.Children(field).Where(n => f.Kind(n) == "decorator").SelectMany(f.Children).Append(f.Field(field, "value")))
                    if (f.AngularImported(f.Text(f.Field(call, "function"))) is "inject" or "Inject" &&
                        f.AngularImported(f.Text(f.Children(f.Field(call, "arguments")).FirstOrDefault(-1)), "@angular/material/dialog") == token) matched = true;
                if (matched && name >= 0) yield return (field, f.Text(name));
            }
        }
        private static IEnumerable<int> AngularDialogCalls(AngularDecl d)
        {
            var f = d.File;
            var receivers = AngularInjections(d, "MatDialog").Select(m => "this." + m.Name).ToHashSet(StringComparer.Ordinal);
            if (receivers.Count == 0) yield break;
            foreach (int call in d.Members.Where(n => f.Kind(n) == "call_expression"))
            {
                int callee = f.Field(call, "function");
                if (receivers.Contains(f.Text(f.Field(callee, "object"))) && f.Text(f.Field(callee, "property")) == "open") yield return call;
            }
        }
        private void AngularDialogs(AngularDecl d, SortedSet<string> names, HashSet<string> roots, AngularPacket packet)
        {
            var f = d.File;
            foreach (int call in AngularDialogCalls(d))
            {
                if (f.Children(f.Field(call, "arguments")).ToArray() is not [int target, int options] || f.Kind(target) != "identifier" || f.Kind(options) != "object" ||
                    AngularResolve(d, f.Text(target)) is not {} link || link.Target.Kind != "Component" || Template(link.Target) is not {} template) continue;
                int data = f.AngularPair(options, "data");
                if (data < 0 || !names.Concat(roots).Any(n => AngularMentions(f.Text(call), n))) continue;
                var inputs = AngularInjections(link.Target, "MAT_DIALOG_DATA").ToArray();
                var consumers = template.Bindings.Where(b => b.Output && inputs.Any(m => AngularMentions(b.Expression, m.Name)) &&
                    (f.Kind(data) != "object" && names.Any(n => AngularMentions(f.Text(data), n)) || names.Any(n => AngularMentions(b.Expression, n)))).Take(2).ToArray();
                if (consumers.Length == 0) continue;
                packet.Add(new(f, call, "frontend_dialog_handoff_context", link.Target.Name));
                foreach (var member in inputs) packet.Add(new(link.Target.File, member.Node, "frontend_dialog_data_context", member.Name));
                foreach (var b in consumers) packet.Add(b.Match, "frontend_template_binding_context", link.Target.Name);
                foreach (var proof in link.Proof) packet.Add(proof);
                packet.Add(link.Target.Metadata);
            }
        }
    }
}
