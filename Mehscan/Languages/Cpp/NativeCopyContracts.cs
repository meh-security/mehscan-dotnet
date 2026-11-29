namespace Mehscan;

internal sealed record NativeCopyEffect(int Arity, int Source, int Count, SourceMatch Definition, SourceMatch Operation,
    SourceMatch? Initializers = null);
internal sealed partial class NativeDocument
{
    private const string CopyEngine = "tree-sitter c-family defined-copy subtraction relationship";
    private const string CopyPathEngine = "mehscan c-family defined-copy subtraction relationship 1";
    private static readonly string[] CopyCwes = ["CWE-191", "CWE-195", "CWE-125"];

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
        int initializers = Children(function).FirstOrDefault(n => Kind(n) == "field_initializer_list", -1);
        if (initializers >= 0 && (Within(initializers, "assignment_expression").Any() || Within(initializers, "update_expression").Any())) return null;
        return new(parametersInOrder.Length, from, count, Match(function), Match(operation), initializers < 0 ? null : Match(initializers));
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

    internal void CollectCopyRelationships(NativeSourceProject project)
    {
        if (!HasText("-"u8)) return;
        var visible = project.Visible(file.FullPath);
        if (tree.Language == AstGrep.Language.Cpp) CollectConstructorCopies(project);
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
                TraceCopy(call.Node, call.Args, from, count, effect, sites, body, project);
            }
        }
    }

    private bool ScalarInteger(int use, out int declaration, out bool volatileRead)
    {
        volatileRead = false;
        if (!IntegerType(use, out int type, out declaration)) return false;
        volatileRead = Flag(declaration, "volatile"u8);
        return ScalarType(type, ref volatileRead);
    }

    private bool ScalarType(int type, ref bool volatileRead) => ScalarIntegerSignedness(type, ref volatileRead).HasValue;

    private bool? ScalarIntegerSignedness(int type, ref bool volatileRead, int depth = 0)
    {
        if (type < 0 || depth >= 6) return null;
        string spelling = string.Join(' ', Text(type).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        int separator = spelling.LastIndexOf("::", StringComparison.Ordinal);
        string terminal = separator < 0 ? spelling : spelling[(separator + 2)..];
        if (separator > 0 && (spelling[..separator] is not ("std" or "::std") ||
            Names.BindingDeclaration(type, "std") >= 0 || Names.Macro("std", type))) return null;
        int localType = Names.BindingDeclaration(type, terminal);
        if (separator < 0 && Kind(localType) is "class_specifier" or "struct_specifier" or "enum_specifier") return null;
        if (separator < 0 && Kind(localType) is "type_definition" or "alias_declaration")
        {
            if (Field(localType, "declarator") is >= 0 and var declarator &&
                Kind(declarator) is not ("type_identifier" or "identifier")) return null;
            volatileRead |= Flag(localType, "volatile"u8);
            return ScalarIntegerSignedness(Field(localType, "type"), ref volatileRead, depth + 1);
        }
        if (spelling is "unsigned" or "unsigned int" or "unsigned short" or "unsigned short int" or
            "unsigned long" or "unsigned long int" or "unsigned long long" or "unsigned long long int" or "unsigned char" ||
            terminal is "size_t" or "uint8_t" or "uint16_t" or "uint32_t" or "uint64_t") return false;
        if (spelling is "signed" or "signed int" or "int" or "signed short" or "short" or "short int" or "signed short int" or
            "long" or "long int" or "signed long" or "signed long int" or "long long" or "long long int" or "signed long long" or
            "signed long long int" or "signed char" ||
            terminal is "ssize_t" or "ptrdiff_t" or "int8_t" or "int16_t" or "int32_t" or "int64_t") return true;
        return null;
    }

    private bool PlainCopyOperand(int operand)
    {
        operand = Unwrap(operand);
        if (Kind(operand) == "binary_expression" && Is(Field(operand, "operator"), "+"u8) &&
            Kind(Unwrap(Field(operand, "left"))) == "identifier" && Unsigned(Unwrap(Field(operand, "right")), out _))
            return PlainCopyOperand(Field(operand, "left"));
        if (Kind(operand) is "number_literal" or "string_literal" or "null") return true;
        if (Kind(operand) != "identifier") return false;
        int binding = Names.BindingDeclaration(operand, Text(operand));
        if (binding < 0 || Flag(binding, "volatile"u8)) return false;
        return Kind(Field(binding, "declarator")) is "pointer_declarator" or "array_declarator" ||
            ScalarInteger(operand, out _, out bool volatileRead) && !volatileRead;
    }

    private void TraceCopy(int site, int[] operands, int from, int count, NativeCopyEffect? effect, FunctionSites sites, int body, NativeSourceProject project)
    {
        count = Unwrap(count);
        if (Kind(count) != "binary_expression" || !Is(Field(count, "operator"), "-"u8) ||
            !Unsigned(Unwrap(Field(count, "right")), out ulong amount) || amount == 0 || !Applicable(site)) return;
        int input = Unwrap(Field(count, "left"));
        bool volatileRead = false;
        if (!IntegerType(input, out int type, out int declaration) || !Covers(declaration, site) ||
            ScalarIntegerSignedness(type, ref volatileRead) is not bool signed) return;
        volatileRead |= Flag(declaration, "volatile"u8);
        bool stable = !volatileRead && operands.All(a => Unwrap(a) == count || PlainCopyOperand(a));
        int guard = stable ? FindCopyGuard(sites, body, input, declaration, site, amount, signed) : -1;
        SourceMatch[]? rejectionDefinitions = null;
        if (stable && guard < 0 && tree.Language == AstGrep.Language.Cpp)
            (guard, rejectionDefinitions) = FindCallGuard(project, sites, input, site, amount, signed);
        EmitCopy(site, from, count, input, declaration, effect, guard, stable, rejectionDefinitions);
    }

    private void EmitCopy(int site, int from, int count, int input, int declaration, NativeCopyEffect? effect, int guard, bool stable,
        SourceMatch[]? rejectionDefinitions)
    {
        var origin = Observe(count, "c-family-subtracted-copy-input", "source", "integer_extent_input", CopyCwes,
            ["native", "defined-copy-subtraction"], CopyEngine, [("value", input), ("declaration", declaration)]);
        var contract = Observe(site, "c-family-defined-copy-contract", "resource", "memory_copy_contract", CopyCwes,
            effect?.Initializers == null ? ["native", "defined-copy-subtraction"] :
                ["native", "defined-copy-subtraction", "copy-effect:member-initializer-effects-unresolved"], CopyEngine,
            effect == null ? [("source_operand", from), ("standard_copy", site)] : [("source_operand", from)]);
        if (effect != null)
        {
            contract.Captures["definition"] = effect.Definition;
            contract.Captures["defined_copy"] = effect.Operation;
            if (effect.Initializers != null) contract.Captures["member_initializers"] = effect.Initializers;
        }

        var proof = guard < 0 ? null : Observe(guard, "c-family-copy-subtraction-lower-bound", "validation",
            "memory_extent_lower_bound_validation", CopyCwes, ["native", "defined-copy-subtraction"], CopyEngine,
            [("lower_bound_check", guard)], [origin.Id]);
        if (proof != null && rejectionDefinitions != null)
            for (int i = 0; i < rejectionDefinitions.Length; i++) proof.Captures[$"rejecting_definition_{i}"] = rejectionDefinitions[i];
        string[] related = proof == null ? [origin.Id, contract.Id] : [origin.Id, contract.Id, proof.Id];
        string[] tags = stable ? ["native", "defined-copy-subtraction"] :
            ["native", "defined-copy-subtraction", "copy-effect:operand-evaluation-unresolved"];
        var sink = Observe(site, "c-family-subtracted-copy-extent", "sink", "subtracted_memory_extent", CopyCwes, tags,
            CopyEngine, [("extent", count), ("source", from)], related);
        Relationship(origin, sink, CopyCwes, CopyPathEngine, "subtracted_copy_count_lower_bound_unproven", proof,
            [Step("assignment", contract)], depth: effect == null ? 0 : 1);
    }
}
