namespace Mehscan;

internal sealed record NativeCopyEffect(int Arity, int Source, int Count, SourceMatch Definition, SourceMatch Operation);
internal sealed record NativeCopyIndex(string Path, string[] Headers, Dictionary<string, NativeCopyEffect?> Effects);

internal sealed class NativeCopyProject(IEnumerable<NativeCopyIndex> indexes)
{
    private readonly Dictionary<string, NativeCopyIndex> documents = indexes.ToDictionary(index => index.Path,
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    internal Dictionary<string, NativeCopyEffect?> Visible(string path)
    {
        var visible = new Dictionary<string, NativeCopyEffect?>(StringComparer.Ordinal);
        if (!documents.ContainsKey(path)) return visible;
        var pending = new Queue<string>();
        var visited = new HashSet<string>(documents.Comparer);
        pending.Enqueue(path);
        while (pending.TryDequeue(out string? next))
        {
            if (!visited.Add(next) || !documents.TryGetValue(next, out var document)) continue;
            foreach (var (name, effect) in document.Effects)
                if (!visible.TryAdd(name, effect)) visible[name] = null;
            foreach (string header in document.Headers) pending.Enqueue(header);
        }
        return visible;
    }
}

internal sealed partial class NativeDocument
{
    private const string CopyEngine = "tree-sitter c-family defined-copy subtraction relationship";
    private const string CopyPathEngine = "mehscan c-family defined-copy subtraction relationship 1";
    private static readonly string[] CopyCwes = ["CWE-191", "CWE-195", "CWE-125"];

    internal NativeCopyIndex IndexCopyContracts()
    {
        var includes = new List<string>();
        foreach (int include in Within(0, "preproc_include"))
        {
            int path = Field(include, "path");
            if (Kind(path) != "string_literal" || !WellFormed(include) || Available(include).State != "always") continue;
            if (Literals.Evaluate(path).Value is not StringLiteral { Value: var header } ||
                header.Length == 0 || header.Contains('\0') || Path.IsPathRooted(header)) continue;
            try { includes.Add(Path.GetFullPath(header, Path.GetDirectoryName(file.FullPath)!)); }
            catch (ArgumentException) { }
        }
        var effects = new Dictionary<string, NativeCopyEffect?>(StringComparer.Ordinal);
        bool candidate = MightCopy();
        foreach (int function in Within(0, "function_definition"))
        {
            if (!Names.FreeFunctionName(function, out string name)) continue;
            var effect = candidate ? SummarizeCopy(function) : null;
            if (!effects.TryAdd(name, effect)) effects[name] = null;
        }
        return new(file.FullPath, [..includes], effects);
    }

    private bool MightCopy() => HasText("memcpy"u8) || HasText("memmove"u8) || HasText("copy_n"u8);

    private NativeCopyEffect? SummarizeCopy(int function)
    {
        if (Available(function).State != "always") return null;
        int declarator = Field(function, "declarator");
        int parameters = Field(declarator, "parameters");
        if (Kind(declarator) != "function_declarator" || parameters < 0) return null;
        var parametersInOrder = Children(parameters).ToArray();
        if (parametersInOrder.Length < 2 || parametersInOrder.Any(p => Kind(p) != "parameter_declaration")) return null;
        int body = Field(function, "body");
        // Single unconditional forwarding statement. Any added behavior needs
        // its own bounded summary before callers can inherit the copy contract.
        int statement = SingleOperand(body);
        if (Kind(statement) is not ("expression_statement" or "return_statement")) return null;
        int operation = SingleOperand(statement);
        if (Kind(operation) != "call_expression") return null;
        var call = Site(operation);
        if (!StandardCopy(call, out int sourceOperand, out int countOperand) || !Applicable(operation)) return null;
        int from = ParameterIndex(parametersInOrder, sourceOperand), count = ParameterIndex(parametersInOrder, countOperand);
        if (from < 0 || count < 0 || from == count || !ScalarInteger(countOperand, out _, out _) ||
            Kind(Field(parametersInOrder[from], "declarator")) is not ("pointer_declarator" or "array_declarator")) return null;
        return new(parametersInOrder.Length, from, count, Match(function), Match(operation));
    }

    private int ParameterIndex(int[] parameters, int argument)
    {
        for (int i = 0; i < parameters.Length; i++)
            if (SameLocal(DeclaratorNode(Field(parameters[i], "declarator")), argument)) return i;
        return -1;
    }

    private bool StandardCopy(Call call, out int from, out int count)
    {
        from = count = -1;
        if (call.Args.Length != 3) return false;
        if (call.Name is "std::copy_n" or "::std::copy_n")
        {
            from = call.Arg(0);
            count = call.Arg(1);
            return true;
        }
        if (Names.CallName(call.Node, call.Callee) is not ("memcpy" or "memmove")) return false;
        from = call.Arg(1);
        count = call.Arg(2);
        return true;
    }

    internal void CollectCopyRelationships(NativeCopyProject project)
    {
        if (!HasText("-"u8)) return;
        var visible = project.Visible(file.FullPath);
        if (!MightCopy() && !visible.Values.Any(e => e != null)) return;
        foreach (var (function, sites) in Scopes())
        {
            int body = Field(function, "body");
            foreach (var call in sites.Calls)
            {
                NativeCopyEffect? effect = null;
                if (!StandardCopy(call, out int from, out int count))
                {
                    if (!Names.CopyTarget(call.Node, call.Name, visible, out effect) || effect == null || effect.Arity != call.Args.Length) continue;
                    from = call.Arg(effect.Source);
                    count = call.Arg(effect.Count);
                }
                count = Unwrap(count);
                if (Kind(count) != "binary_expression" || !Is(Field(count, "operator"), "-"u8) ||
                    !Unsigned(Unwrap(Field(count, "right")), out ulong amount) || amount == 0 || !Applicable(call.Node)) continue;
                int input = Unwrap(Field(count, "left"));
                if (!ScalarInteger(input, out int declaration, out bool volatileRead) || !Covers(declaration, call.Node)) continue;
                bool operands = !volatileRead && call.Args.All(a => Unwrap(a) == count || PlainCopyOperand(a));
                int guard = operands ? FindRejectingGuard(sites, body, input, declaration, call.Node, amount) : -1;
                EmitCopy(call, from, count, input, declaration, effect, guard, operands);
            }
        }
    }

    private bool ScalarInteger(int use, out int declaration, out bool volatileRead)
    {
        volatileRead = false;
        if (!IntegerType(use, out int type, out declaration)) return false;
        volatileRead = Flag(declaration, "volatile"u8);
        string spelling = Text(type);
        int separator = spelling.LastIndexOf("::", StringComparison.Ordinal);
        string terminal = separator < 0 ? spelling : spelling[(separator + 2)..];
        int localType = Names.BindingDeclaration(use, terminal);
        if (Kind(localType) is "class_specifier" or "struct_specifier") return false;
        return spelling is "int" or "unsigned" or "unsigned int" or "long" or "long int" or "unsigned long" or
            "long long" or "unsigned long long" or "short" or "unsigned short" or "ssize_t" or "ptrdiff_t" ||
            terminal is "size_t" or "int8_t" or "uint8_t" or "int16_t" or "uint16_t" or "int32_t" or "uint32_t" or "int64_t" or "uint64_t";
    }

    private bool PlainCopyOperand(int operand)
    {
        operand = Unwrap(operand);
        if (Kind(operand) is "number_literal" or "string_literal" or "null") return true;
        if (Kind(operand) != "identifier") return false;
        int binding = Names.BindingDeclaration(operand, Text(operand));
        if (binding < 0 || Flag(binding, "volatile"u8)) return false;
        return Kind(Field(binding, "declarator")) is "pointer_declarator" or "array_declarator" ||
            ScalarInteger(operand, out _, out bool volatileRead) && !volatileRead;
    }

    private void EmitCopy(Call call, int from, int count, int input, int declaration, NativeCopyEffect? effect, int guard, bool stable)
    {
        var origin = Observe(count, "c-family-subtracted-copy-input", "source", "integer_extent_input", CopyCwes,
            ["native", "defined-copy-subtraction"], CopyEngine, [("value", input), ("declaration", declaration)]);
        var contract = Observe(call.Node, "c-family-defined-copy-contract", "resource", "memory_copy_contract", CopyCwes,
            ["native", "defined-copy-subtraction"], CopyEngine,
            effect == null ? [("source_operand", from), ("standard_copy", call.Node)] : [("source_operand", from)]);
        if (effect != null)
        {
            contract.Captures["definition"] = effect.Definition;
            contract.Captures["defined_copy"] = effect.Operation;
        }

        var proof = guard < 0 ? null : Observe(guard, "c-family-copy-subtraction-lower-bound", "validation",
            "memory_extent_lower_bound_validation", CopyCwes, ["native", "defined-copy-subtraction"], CopyEngine,
            [("lower_bound_check", guard)], [origin.Id]);
        string[] related = proof == null ? [origin.Id, contract.Id] : [origin.Id, contract.Id, proof.Id];
        string[] tags = stable ? ["native", "defined-copy-subtraction"] :
            ["native", "defined-copy-subtraction", "copy-effect:operand-evaluation-unresolved"];
        var sink = Observe(call.Node, "c-family-subtracted-copy-extent", "sink", "subtracted_memory_extent", CopyCwes, tags,
            CopyEngine, [("extent", count), ("source", from)], related);
        Relationship(origin, sink, CopyCwes, CopyPathEngine, "subtracted_copy_count_lower_bound_unproven", proof,
            [Step("assignment", contract)], depth: effect == null ? 0 : 1);
    }
}
