namespace Mehscan;

internal sealed record NativeConstructor(string Type, int Arity, string Signature, bool Declaration, bool Available,
    NativeCopyEffect? Copy);
internal sealed record NativeRejectEffect(string Name, int Arity, SourceMatch Definition, string? Forward = null, int ForwardArity = 0);

internal sealed partial class NativeSourceProject
{
    private readonly ILookup<string, (NativeSourceIndex File, NativeConstructor Value)> constructors =
        indexes.SelectMany(file => file.Constructors.Select(value => (File: file, Value: value))).ToLookup(x => x.Value.Type, StringComparer.Ordinal);

    private readonly ILookup<string, (NativeSourceIndex File, NativeRejectEffect? Value)> guards = indexes
        .SelectMany(f => f.Guards.Select(pair => (File: f, pair.Key, pair.Value)))
        .ToLookup(x => x.Key, x => (x.File, x.Value), StringComparer.Ordinal);

    internal Dictionary<string, NativeCopyEffect?> VisibleConstructors(string path)
    {
        var result = new Dictionary<string, NativeCopyEffect?>(StringComparer.Ordinal);
        var visible = Included(path).ToArray();
        var included = visible.Select(f => f.Path).ToHashSet(documents.Comparer);
        foreach (var declarations in visible.SelectMany(f => f.Constructors).Where(c => c.Declaration)
            .GroupBy(c => c.Type, StringComparer.Ordinal))
        {
            foreach (var group in declarations.GroupBy(c => c.Arity))
            {
                string key = ConstructorKey(declarations.Key, group.Key);
                var signatures = group.ToArray();
                result[key] = null;
                if (signatures.Length != 1 || !signatures[0].Available) continue;
                var declaration = signatures[0];
                var definitions = constructors[declaration.Type].Where(x => !x.Value.Declaration && x.Value.Arity == declaration.Arity &&
                    (included.Contains(x.File.Path) || Included(x.File.Path).Any(f => included.Contains(f.Path) &&
                        f.Constructors.Contains(declaration)))).Select(x => x.Value).ToArray();
                if (definitions.Length == 1 && definitions[0].Available && definitions[0].Signature == declaration.Signature)
                    result[key] = definitions[0].Copy;
            }
        }
        return result;
    }

    internal static string ConstructorKey(string type, int arity) =>
        string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{type}\0{arity}");

    internal bool HasGuard(string name) => guards.Contains(name);

    internal SourceMatch[]? ProvesRejection(string path, string name, int arity, string allowedNamespace, int depth = 0)
    {
        if (depth >= 4 || allowedNamespace != NamespaceOf(name)) return null;
        var visible = Included(path).Select(f => f.Path).ToHashSet(documents.Comparer);
        var definitions = guards[name].Where(x => visible.Contains(x.File.Path) ||
            Included(x.File.Path).Any(f => visible.Contains(f.Path) && f.GuardDeclarations.Contains((name, arity)))).ToArray();
        if (definitions is not [(var owner, { } guard)] || guard.Arity != arity) return null;
        if (guard.Forward == null) return [guard.Definition];
        var target = ProvesRejection(owner.Path, guard.Forward, guard.ForwardArity, allowedNamespace, depth + 1);
        return target == null ? null : [guard.Definition, ..target];
    }

    internal static string NamespaceOf(string name)
    {
        int separator = name.LastIndexOf("::", StringComparison.Ordinal);
        return separator < 0 ? "" : name[..separator];
    }
}

internal sealed partial class NativeDocument
{
    private void IndexConstructorDeclarations(List<NativeConstructor> constructors)
    {
        foreach (var kind in new[] { "class_specifier", "struct_specifier" })
            foreach (int type in Within(0, kind))
            {
                string name = Text(Field(type, "name"));
                int body = Field(type, "body");
                if (body < 0 || !NativeCallIndex.Identifier(name) || Function(type) >= 0 ||
                    Ancestor(type, "template_declaration") >= 0 || Ancestor(type, "class_specifier") >= 0 ||
                    Ancestor(type, "struct_specifier") >= 0) continue;
                string qualified = Names.QualifiedName(type, name);
                // Walk only the class's immediate members, including preprocessor alternatives.
                foreach (int declaration in Within(body, "function_declarator"))
                {
                    int parent = Parent(declaration);
                    if (Ancestor(declaration, "field_declaration_list") != body ||
                        Kind(parent) is not ("declaration" or "field_declaration" or "function_definition") ||
                        !Is(Field(declaration, "declarator"), tree.Text(Field(type, "name")))) continue;
                    if (Available(declaration).State == "excluded" || ParameterSignature(declaration, out int arity) is not {} signature) continue;
                    constructors.Add(new(qualified, arity, signature, true, Available(declaration).State == "always", null));
                    if (Kind(parent) == "function_definition")
                        constructors.Add(new(qualified, arity, signature, false, Available(declaration).State == "always", SummarizeCopy(parent)));
                }
            }
    }

    private void IndexConstructorDefinition(int function, List<NativeConstructor> constructors)
    {
        int declarator = Field(function, "declarator");
        string name = Text(Field(declarator, "declarator")).Trim();
        int separator = name.LastIndexOf("::", StringComparison.Ordinal);
        if (separator < 0 || Field(function, "type") >= 0 || Ancestor(function, "template_declaration") >= 0) return;
        string owner = name[..separator];
        if (name[(separator + 2)..] != owner[(owner.LastIndexOf(':') + 1)..] ||
            !owner.Split("::", StringSplitOptions.RemoveEmptyEntries).All(NativeCallIndex.Identifier) ||
            ParameterSignature(declarator, out int arity) is not {} signature) return;
        constructors.Add(new(Names.QualifiedName(function, owner), arity, signature, false, Available(function).State == "always", SummarizeCopy(function)));
    }

    private string? ParameterSignature(int declarator, out int arity)
    {
        var parameters = Children(Field(declarator, "parameters")).ToArray();
        arity = parameters.Length;
        List<string> signature = [];
        foreach (int parameter in parameters)
        {
            int type = Field(parameter, "type"), argument = Field(parameter, "declarator");
            if (Kind(parameter) != "parameter_declaration" || type < 0) return null;
            string prefix = string.Concat(Children(parameter).Where(n => Kind(n) == "type_qualifier").Select(Text).Order(StringComparer.Ordinal));
            string shape = Kind(argument) switch
            {
                "" or "identifier" => "",
                "pointer_declarator" or "abstract_pointer_declarator" when !Within(argument, "pointer_declarator").Any() &&
                    !Within(argument, "abstract_pointer_declarator").Any() => "*",
                "reference_declarator" or "abstract_reference_declarator" => Flag(argument, "&&"u8) ? "&&" : "&",
                "function_declarator" or "abstract_function_declarator" when
                    Kind(Field(argument, "declarator")) is "parenthesized_declarator" or "abstract_parenthesized_declarator" &&
                    ParameterSignature(argument, out _) is {} arguments => "(*)(" + arguments + ")",
                _ => "?"
            };
            if (shape == "?") return null;
            signature.Add(prefix + string.Concat(Text(type).Where(c => !char.IsWhiteSpace(c))) + shape);
        }
        return string.Join(",", signature);
    }

    private void CollectConstructorCopies(NativeSourceProject project)
    {
        var constructors = project.VisibleConstructors(file.FullPath);
        if (!constructors.Values.Any(e => e != null)) return;
        var scopes = Scopes();
        var empty = new FunctionSites();
        foreach (int function in Within(0, "function_definition"))
        {
            int type = Field(function, "type"), body = Field(function, "body");
            if (Kind(type) is not ("type_identifier" or "qualified_identifier")) continue;
            foreach (int statement in Within(body, "return_statement"))
            {
                if (Function(statement) != function || Kind(SingleOperand(statement)) != "initializer_list") continue;
                var arguments = Children(SingleOperand(statement)).ToArray();
                string Key(string name) => NativeSourceProject.ConstructorKey(name, arguments.Length);
                string? name = Names.OwnedProjectName(type, Text(type), n => constructors.ContainsKey(Key(n)), types: true);
                if (name == null || constructors.GetValueOrDefault(Key(name)) is not {} effect) continue;
                TraceCopy(statement, arguments, arguments[effect.Source], arguments[effect.Count], effect,
                    scopes.GetValueOrDefault(function, empty), body, project);
            }
        }
    }

    private NativeRejectEffect? RejectionSummary(int function, string name)
    {
        if (Available(function).State != "always") return null;
        var parameters = Children(Field(Field(function, "declarator"), "parameters")).ToArray();
        if (parameters.Length == 0 || !Is(Field(parameters[0], "type"), "bool"u8) ||
            Field(parameters[0], "declarator") is not (>= 0 and var predicate) || Kind(predicate) != "identifier") return null;
        int statement = SingleOperand(Field(function, "body"));
        if (!WellFormed(statement) || Available(statement).State != "always") return null;
        if (Kind(statement) == "if_statement" && Field(statement, "alternative") < 0)
        {
            int condition = Unwrap(Field(statement, "condition")), reject = Field(statement, "consequence");
            if (Kind(reject) == "compound_statement") reject = SingleOperand(reject);
            if (Kind(condition) == "unary_expression" && tree.Children(condition).Any(n => Is(n, "!"u8)) &&
                SameLocal(predicate, Field(condition, "argument")) && Kind(reject) == "throw_statement" && Applicable(reject))
                return new(name, parameters.Length, Match(function));
        }
        if (Kind(statement) != "expression_statement" || Kind(SingleOperand(statement)) != "call_expression") return null;
        var call = Site(SingleOperand(statement));
        if (!SameLocal(call.Arg(0), predicate) || call.Args.Skip(1).Any(a => Within(a, "identifier").Any(i => SameLocal(i, predicate)) ||
            SameLocal(a, predicate))) return null;
        string target = call.Name.Split('<', 2)[0].Trim();
        if (!target.Split("::", StringSplitOptions.RemoveEmptyEntries).All(NativeCallIndex.Identifier) || target.Length == 0) return null;
        return new(name, parameters.Length, Match(function), Names.QualifiedName(function, target), call.Args.Length);
    }

    private (int Node, SourceMatch[]? Definitions) FindCallGuard(NativeSourceProject project, FunctionSites sites, int input, int use, ulong amount)
    {
        if (Flow.At(use).State != "reachable") return (-1, null);
        foreach (var call in sites.Calls)
        {
            if (call.Node >= use) break;
            if (!Applicable(call.Node) || !IsStraightStatement(call.Node, Ancestor(use, "compound_statement")) ||
                !Covers(call.Node, use) || !Unchanged(sites, input, call.Node, use) || !NoCallCanChange(sites, input, call.Node, use) ||
                !MinimumTest(call.Arg(0), input, amount) || call.Args.Skip(1).Any(a => !PlainCopyOperand(a))) continue;
            string? name = Names.OwnedProjectName(call.Node, call.Name.Split('<', 2)[0], project.HasGuard, types: false);
            if (name == null) continue;
            if (project.ProvesRejection(file.FullPath, name, call.Args.Length, NativeSourceProject.NamespaceOf(name)) is {} definitions)
                return (call.Node, definitions);
        }
        return (-1, null);
    }

    private bool MinimumTest(int node, int input, ulong amount, int depth = 0)
    {
        node = Unwrap(node);
        if (depth >= 6 || Kind(node) != "binary_expression") return false;
        int left = Unwrap(Field(node, "left")), right = Unwrap(Field(node, "right")), op = Field(node, "operator");
        if (Is(op, "&&"u8)) return MinimumTest(left, input, amount, depth + 1) || MinimumTest(right, input, amount, depth + 1);
        return SameLocal(left, input) && Unsigned(right, out ulong bound) &&
            (Is(op, ">="u8) && bound >= amount || Is(op, ">"u8) && (amount == 0 || bound >= amount - 1));
    }
}
