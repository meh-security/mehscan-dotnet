namespace Mehscan;

internal sealed record NativeInvalidationContract(string Name, string Signature, int Arity, int PointerParameter,
    string Status, SourceMatch Definition, bool FileLocal);

internal sealed partial class NativeSourceProject
{
    private readonly ILookup<string, (NativeSourceIndex File, NativeInvalidationContract Contract)> invalidations =
        indexes.SelectMany(f => f.Invalidations.Select(c => (File: f, Contract: c))).ToLookup(x => x.Contract.Name, StringComparer.Ordinal);

    internal bool HasInvalidations => invalidations.Count > 0;
    internal bool HasInvalidation(string name) => invalidations.Contains(name);
    internal IEnumerable<string> InvalidationNames => invalidations.Select(group => group.Key);

    internal NativeInvalidationContract? Invalidation(string name, string path, IEnumerable<string> signatures)
    {
        var sameFile = invalidations[name].Where(x => documents.Comparer.Equals(x.File.Path, path)).ToArray();
        if (sameFile.Length != 0) return sameFile.Length == 1 ? sameFile[0].Contract : null;
        if (documents.TryGetValue(path, out var caller) && caller.Effects.ContainsKey(name)) return null;
        var declared = signatures.Distinct(StringComparer.Ordinal).ToArray();
        if (declared.Length != 1) return null;
        var external = invalidations[name].Where(x => !x.Contract.FileLocal && x.Contract.Signature == declared[0]).ToArray();
        return external.Length == 1 ? external[0].Contract : null;
    }
}

internal sealed partial class NativeDocument
{
    private const string InvalidationEngine = "tree-sitter c-family documented-invalidation relationship";
    private const string InvalidationPathEngine = "mehscan c-family documented-invalidation relationship 1";
    private static readonly string[] InvalidationCwes = ["CWE-416"];
    private static readonly string[] InvalidationPhrases =
        ["was freed", "is freed", "no longer valid", "becomes invalid", "became invalid", "was invalidated"];

    private NativeInvalidationContract? InvalidationContract(int function, string name)
    {
        int comment = function - 1;
        if (Kind(comment) != "comment" || Parent(comment) != Parent(function) ||
            !tree.Text(comment).StartsWith("/*"u8) || Available(function).State != "always") return null;
        string text = Text(comment);
        int start = text.IndexOf("returns ", StringComparison.OrdinalIgnoreCase);
        if (start < 0) return null;
        ReadOnlySpan<char> clause = text.AsSpan(start + "returns ".Length).TrimStart();
        int end = clause.IndexOf('.');
        if (end >= 0) clause = clause[..end];
        int i = 0;
        while (i < clause.Length && (char.IsAsciiLetterOrDigit(clause[i]) || clause[i] == '_')) i++;
        string status = clause[..i].ToString();
        if (!NativeCallIndex.Identifier(status)) return null;
        bool describesInvalidation = false;
        foreach (string phrase in InvalidationPhrases)
            describesInvalidation |= clause[i..].Contains(phrase, StringComparison.OrdinalIgnoreCase);
        if (!describesInvalidation) return null;

        int declarator = Field(function, "declarator");
        if (ParameterSignature(declarator, out int arity) is not {} signature) return null;
        var parameters = Children(Field(declarator, "parameters")).ToArray();
        int[] pointers = Enumerable.Range(0, parameters.Length).Where(p => Kind(Field(parameters[p], "declarator")) is
            "pointer_declarator" or "abstract_pointer_declarator").ToArray();
        if (pointers is not [var pointer]) return null;
        return new(name, Text(Field(function, "type")) + "\0" + signature, arity, pointer, status, Match(comment), FileLocalFunction(function));
    }

    private bool FileLocalFunction(int function) => Children(function).Any(n => Kind(n) == "storage_class_specifier" && Is(n, "static"u8)) ||
        tree.Ancestors(function).Any(n => Kind(n) == "namespace_definition" && Field(n, "name") < 0);

    private void CollectInvalidationContracts(NativeSourceProject project)
    {
        if (!project.HasInvalidations || !project.InvalidationNames.Any(name =>
            HasText(System.Text.Encoding.UTF8.GetBytes(name[(name.LastIndexOf(':') + 1)..])))) return;
        var prototypes = new Dictionary<string, string[]>(StringComparer.Ordinal);
        foreach (var (function, sites) in Scopes())
            foreach (var call in sites.Calls)
            {
                if (Kind(call.Callee) is not ("identifier" or "qualified_identifier") || !Applicable(call.Node)) continue;
                string? name = Names.OwnedProjectName(call.Node, call.Name, project.HasInvalidation, types: false);
                if (name == null) continue;
                if (!prototypes.TryGetValue(name, out var signatures))
                    prototypes.Add(name, signatures = project.VisiblePrototypes(file.FullPath, name).ToArray());
                var contract = project.Invalidation(name, file.FullPath, signatures);
                if (contract == null || call.Args.Length != contract.Arity) continue;
                int pointer = Unwrap(call.Arg(contract.PointerParameter));
                if (Kind(pointer) != "identifier" || Names.BindingDeclaration(pointer, Text(pointer)) < 0) continue;
                int use = PostInvalidationUse(function, sites, call.Node, pointer);
                if (use < 0) continue;
                int guard = InvalidationGuard(function, sites, call.Node, use, contract.Status);
                EmitInvalidation(call, pointer, use, guard, contract);
            }
    }

    internal Dictionary<string, string[]> IndexFunctionPrototypes(string[] names)
    {
        var wanted = names.Where(name => HasText(System.Text.Encoding.UTF8.GetBytes(name[(name.LastIndexOf(':') + 1)..])))
            .ToHashSet(StringComparer.Ordinal);
        return wanted.Count == 0 ? new(StringComparer.Ordinal) : FunctionDeclarations().Where(d => wanted.Contains(d.Name))
            .Select(d => (d.Name, Signature: FunctionSignature(d.Declaration, d.Declarator)))
            .Where(d => d.Signature != null).GroupBy(d => d.Name, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.Select(d => d.Signature!).Distinct(StringComparer.Ordinal).ToArray(), StringComparer.Ordinal);
    }

    private string? FunctionSignature(int declaration, int declarator) =>
        ParameterSignature(declarator, out _) is {} signature ? Text(Field(declaration, "type")) + "\0" + signature : null;

    private IEnumerable<string> FunctionPrototypes(string name) => FunctionDeclarations()
        .Where(d => d.Name == name).Select(d => FunctionSignature(d.Declaration, d.Declarator)).OfType<string>();

    private IEnumerable<(int Declaration, int Declarator, string Name)> FunctionDeclarations()
    {
        foreach (int declaration in Within(0, "declaration"))
        {
            if (Function(declaration) >= 0 || Ancestor(declaration, "field_declaration_list") >= 0 ||
                Available(declaration).State != "always" || !WellFormed(declaration) ||
                Children(declaration).Any(n => Kind(n) == "storage_class_specifier" && Is(n, "static"u8))) continue;
            foreach (int declarator in Children(declaration).Where(n => Kind(n) == "function_declarator"))
            {
                int id = Field(declarator, "declarator");
                if (Kind(id) == "identifier") yield return (declaration, declarator, Names.QualifiedName(declarator, Text(id)));
            }
        }
    }

    private int PostInvalidationUse(int function, FunctionSites sites, int origin, int pointer)
    {
        int first = -1;
        for (int node = tree[origin].Next; node < tree[function].Next; node++)
        {
            if (Kind(node) != "identifier" || Function(node) != function || !SameLocal(pointer, node)) continue;
            if (!Unchanged(sites, pointer, origin, node)) break;
            int use = PointerUse(node);
            if (use < 0 || !Applicable(use) || !Covers(origin, use) || !Dominates(origin, use)) continue;
            if (first < 0 || use < first) first = use;
        }
        return first;
    }

    private int PointerUse(int node)
    {
        foreach (int parent in tree.Ancestors(node))
        {
            switch (Kind(parent))
            {
                case "field_expression": case "subscript_expression":
                    return parent;
                case "pointer_expression":
                    return Is(Field(parent, "operator"), "*"u8) ? parent : -1;
                case "argument_list":
                    return Kind(Parent(parent)) == "call_expression" ? Parent(parent) : -1;
                case "assignment_expression":
                    return Inside(node, Field(parent, "right")) ? parent : -1;
                case "return_statement":
                    return parent;
                case "compound_statement": case "function_definition":
                    return -1;
            }
        }
        return -1;
    }

    private int InvalidationGuard(int function, FunctionSites sites, int origin, int use, string status)
    {
        int owner = Parent(origin);
        while (Kind(owner) == "parenthesized_expression") owner = Parent(owner);
        int result = Kind(owner) switch
        {
            "init_declarator" when Unwrap(Field(owner, "value")) == origin => DeclaratorNode(Field(owner, "declarator")),
            "assignment_expression" when Unwrap(Field(owner, "right")) == origin && Is(Field(owner, "operator"), "="u8) => Field(owner, "left"),
            _ => -1
        };
        foreach (int check in Within(function, "if_statement"))
        {
            if (check >= use) break;
            if (!Applicable(check) || !Covers(check, use) || !Dominates(check, use) ||
                Inside(use, check) || !Inside(use, Parent(check)) || Field(check, "alternative") >= 0 ||
                !RejectsBefore(Field(check, "consequence"), use)) continue;
            int condition = Unwrap(Field(check, "condition"));
            if (Kind(condition) != "binary_expression" || !Is(Field(condition, "operator"), "=="u8)) continue;
            int left = Unwrap(Field(condition, "left")), right = Unwrap(Field(condition, "right"));
            if (!StatusMatch(right)) (left, right) = (right, left);
            if (!StatusMatch(right)) continue;
            if (left == origin || result >= 0 && check > origin && Dominates(origin, check) && Covers(origin, check) &&
                SameLocal(result, left) && Unchanged(sites, result, owner, check) && NoCallCanChange(sites, result, owner, check))
                return check;
        }
        return -1;

        bool StatusMatch(int node) => Kind(node) is "identifier" or "qualified_identifier" && Text(node) == status;
    }

    private void EmitInvalidation(Call call, int pointer, int use, int guard, NativeInvalidationContract contract)
    {
        var origin = Observe(call.Node, "c-family-invalidating-return-call", "source", "invalidating_return_contract",
            InvalidationCwes, ["native", "documented-lifetime-contract", "status-result-controls-pointer-validity"],
            InvalidationEngine, [("callee", call.Callee), ("pointer", pointer)]);
        origin.Captures.TryAdd("invalid_status", new(contract.Status, origin.Location));
        origin.Captures.TryAdd("contract_definition", contract.Definition);
        var sink = Observe(use, "c-family-post-invalidation-use", "sink", "post_invalidation_use", InvalidationCwes,
            ["native", "same-function-post-call-use"], InvalidationEngine, [("post_call_use", use)], [origin.Id]);
        sink.Captures.TryAdd("pointer", new(Text(pointer), sink.Location));
        var proof = guard < 0 ? null : Observe(guard, "c-family-invalidation-status-guard", "validation",
            "invalidation_status_validation", InvalidationCwes, ["native", "exact-invalid-status", "terminates-before-pointer-reuse"],
            InvalidationEngine, [("terminating_guard", guard)], [origin.Id]);
        proof?.Captures.TryAdd("invalid_status", new(contract.Status, proof.Location));
        Relationship(origin, sink, InvalidationCwes, InvalidationPathEngine, "documented_invalidating_status_not_handled_before_pointer_reuse",
            proof, proof == null ? [new("ineffective_protection", origin.Location, null, "invalidating status is not handled before pointer reuse")] : null,
            "\0CWE-416", depth: 1);
    }
}
