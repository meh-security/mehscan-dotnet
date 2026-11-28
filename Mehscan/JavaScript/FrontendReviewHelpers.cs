namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private JavaScriptImports? frontendImports;

        private void AddFrontendHelpers(FrontendPacket packet)
        {
            var added = new FrontendPacket(packet.Id);
            var visited = new HashSet<(string Path, string Name)>();
            foreach (var seed in packet.Entries.Where(e => e.Role is "frontend_output_producer_context" or "frontend_output_dependency_context" or
                "frontend_prop_producer_context" or "frontend_prop_value_context" or "frontend_state_writer_context"))
            {
                foreach (var matches in seed.File.ImportedCalls(seed.Node))
                {
                    var targets = matches.SelectMany(m =>
                    {
                        frontendImports ??= new(input.Files.Values);
                        string? target = frontendImports.Candidates(seed.File.Path, m.Module)
                            .Select(c => ResolveFrontendFile(c, input.Files)).FirstOrDefault(p => p != null);
                        return target == null ? System.Array.Empty<(string Path, string Name)>() : [(target, m.Name)];
                    }).ToArray();
                    if (targets is not [var target] || !visited.Add(target)) continue;
                    if (visited.Count > 2) { packet.Partial = true; continue; }
                    var helper = FrontendDocument(input.Files[target.Path]);
                    if (helper == null || helper.ExportedCallable(target.Name) is not [int definition] || !helper.Valid(definition))
                    { packet.Partial = true; continue; }
                    if (!added.Add(helper, definition, "frontend_imported_helper_context", target.Name)) continue;
                    helper.Dependencies(definition, added, false, "frontend_helper_dependency_context");
                    helper.AddSetup(added);
                }
            }
            packet.Partial |= added.Partial;
            int bytes = 0;
            foreach (var fact in added.Entries)
            {
                if (packet.Entries.Any(f => f.File == fact.File && f.Node == fact.Node)) continue;
                var row = fact.File.Tree[fact.Node];
                var location = fact.File.Source.Locate(row.Start, row.End);
                int length = System.Text.Encoding.UTF8.GetByteCount(fact.Excerpt);
                if (bytes + length > 4096 || location.End.Line - location.Start.Line >= 40) { packet.Partial = true; continue; }
                packet.Entries.Add(fact);
                bytes += length;
            }
        }

        private sealed partial class FrontendFile
        {
            internal IEnumerable<List<(string Module, string Name)>> ImportedCalls(int seed)
            {
                foreach (int call in Nodes(seed).Where(n => Kind(n) == "call_expression" && Valid(n)))
                {
                    int callee = Field(call, "function");
                    string name = Text(callee);
                    if (Kind(callee) != "identifier" || Shadowed(call, name)) continue;
                    var targets = new List<(string, string)>();
                    foreach (int import in Imports.Where(i => !tree.Text(i).StartsWith("import type "u8)))
                    {
                        foreach (int n in Nodes(import))
                        {
                            if (Kind(n) == "import_specifier" && !tree.Text(n).StartsWith("type "u8) && Text(Either(n, "alias", "name")) == name)
                                targets.Add((Module(import), Text(Field(n, "name"))));
                            if (Kind(n) == "identifier" && Kind(Parent(n)) == "import_clause" && Text(n) == name)
                                targets.Add((Module(import), "default"));
                        }
                    }
                    if (targets.Count > 0) yield return targets;
                }
            }

            internal int[] ExportedCallable(string name)
            {
                var locals = new HashSet<string>(StringComparer.Ordinal);
                var functions = new HashSet<int>();
                foreach (int export in Children(0).Where(n => Kind(n) == "export_statement" && Valid(n) && Field(n, "source") < 0))
                {
                    if (tree.Text(export).StartsWith("export default "u8))
                    {
                        if (name != "default") continue;
                        foreach (int n in Children(export))
                        {
                            if (Kind(n) == "identifier") locals.Add(Text(n));
                            if (Callable(n)) functions.Add(n);
                        }
                        continue;
                    }
                    foreach (int spec in Nodes(export).Where(n => Kind(n) == "export_specifier" && Text(Either(n, "alias", "name")) == name))
                        locals.Add(Text(Field(spec, "name")));
                    foreach (int decl in Children(export))
                        if (Text(Field(decl, "name")) == name || Children(decl).Any(n => Kind(n) == "variable_declarator" && Text(Field(n, "name")) == name)) locals.Add(name);
                }
                foreach (int declaration in Children(0).SelectMany(n => Kind(n) == "export_statement" ? Children(n) : [n]))
                {
                    if (Kind(declaration) == "function_declaration" && locals.Contains(Text(Field(declaration, "name")))) functions.Add(declaration);
                    if (Kind(declaration) == "lexical_declaration" && tree.Text(declaration).StartsWith("const "u8))
                        foreach (int binding in Children(declaration).Where(n => Kind(n) == "variable_declarator" &&
                            locals.Contains(Text(Field(n, "name"))) && Callable(Field(n, "value")))) functions.Add(binding);
                }
                return [.. functions];
            }

            internal void AddSetup(FrontendPacket added)
            {
                var names = added.Entries.Where(f => f.File == this && Kind(f.Node) == "variable_declarator")
                    .Select(f => Text(Field(f.Node, "name"))).ToHashSet(StringComparer.Ordinal);
                foreach (int n in Children(0).Where(n => Kind(n) == "expression_statement" && Valid(n) &&
                    Nodes(n).Any(i => Kind(i) == "identifier" && names.Contains(Text(i)))))
                    if (added.Add(this, n, "frontend_helper_setup_context", "candidate module effect on helper inputs", 2))
                        Dependencies(n, added, false, "frontend_helper_dependency_context");
            }
        }
    }
}
