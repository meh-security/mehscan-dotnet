namespace Mehscan;

internal sealed partial class RustDocument
{
    private const string RawMemory = "rust_raw_memory_review";
    private const string Allocation = "rust_allocation_review";
    private const string Archive = "rust_archive_extraction_review";
    private const string Parser = "rust_parser_resource_review";

    private bool SafeFunction(int function) => Kind(function) == "function_item" &&
        !tree.Children(function).Any(n => Kind(n) == "function_modifiers" && tree.Children(n).Any(m => Kind(m) == "unsafe"));

    private void CollectReviewBoundaries()
    {
        foreach (int n in calls)
        {
            var call = Site(n);
            int function = Function(n);
            if (!Admitted(n) || Kind(function) != "function_item" || tree[function].End - tree[function].Start > 32768) continue;
            string canonical = call.Receiver < 0 ? CallPath(call) : "";
            CollectAllocation(call, canonical, function);
            CollectArchive(call, function);
            CollectArchiveLinkWrite(call, function);
            CollectArchivePermissions(call, canonical, function);
            CollectRawOwnership(call, canonical, function);
            if (MemoryOperation(call, canonical) && SafeFunction(function)) CollectMemory(call, canonical, function);
            CollectCredentialBoundary(call, function);
            CollectProtocolBoundary(call, function);
            CollectPanicCleanup(call, canonical, function);
            CollectSharedState(call, function);
            CollectDecoderBackReference(call, function);
            CollectCarrierPublication(call, function);
        }
        if (source.Bytes.AsSpan().IndexOf("drop_in_place"u8) >= 0)
            foreach (int n in calls) CollectPanicCleanupHelper(Site(n), Function(n));
        for (int n = 1; n < tree.Count; n++)
        {
            switch (Kind(n))
            {
                case "index_expression": CollectParserIndex(n); break;
                case "if_expression": CollectCapacityReuse(n); break;
                case "loop_expression" or "while_expression": CollectParserChain(n); break;
                case "macro_invocation":
                    CollectRepeatAllocation(n);
                    CollectCredentialOutput(n);
                    break;
                case "impl_item": CollectThreadAssertion(n); break;
            }
        }
    }

    private static bool Vector(string type) => type is "alloc::vec::Vec" or "std::vec::Vec";
    private bool PreludeVec(int n) => !IsHidden(n, "Vec", localValue: false) &&
        Canonical(n, "Vec", localValue: false) == "Vec";

    private void CollectAllocation(Call call, string canonical, int function)
    {
        int extent = call.Arg(0);
        if (extent < 0) return;
        bool factory = canonical is "std::vec::Vec::with_capacity" or "alloc::vec::Vec::with_capacity" ||
            canonical == "Vec::with_capacity" && PreludeVec(call.Node);
        bool growth = call.Method is "reserve" or "reserve_exact" or "try_reserve" or "try_reserve_exact" or "resize" or "resize_with" &&
            AllocationVector(call.Receiver);
        if (factory && ZipTargetAllocation(call, function)) return;
        if ((factory || growth) && Reachable(call.Node).State != "unreachable")
            AllocationReview(call.Node, extent, function, growth ? call.Receiver : -1);
    }

    private bool AllocationVector(int receiver)
    {
        if (Vector(Type(receiver))) return true;
        if (ReceiverMember(Unwrap(receiver), 0) is {} member)
            return Vector(member.Document.DeclaredType(member.Document.Field(member.Node, "type"), conditionalAlias: true));
        return Vector(DeclaredType(LocalTypeNode(receiver), conditionalAlias: true));
    }

    private void CollectRepeatAllocation(int n)
    {
        if (Macro(n) is not ("vec" or "std::vec" or "alloc::vec") || !Admitted(n) || Reachable(n).State == "unreachable") return;
        int tokens = Children(n).LastOrDefault(-1);
        var parts = tree.Children(tokens).Where(part => !tree[part].Extra).ToArray();
        int separator = Array.FindIndex(parts, part => Kind(part) == ";");
        if (separator < 0 || separator + 2 >= parts.Length || Kind(parts[separator + 1]) != "identifier") return;
        bool cast = parts.Length == separator + 5 && Text(parts[separator + 2]) == "as" && Text(parts[separator + 3]) == "usize";
        if (!cast && parts.Length != separator + 3) return;
        int function = Function(n);
        if (Kind(function) == "function_item") AllocationReview(n, parts[separator + 1], function, -1, cast);
    }

    private void AllocationReview(int node, int extent, int function, int receiver, bool decodedOnly = false)
    {
        int arithmetic = SizeArithmetic(extent, 0);
        // A provider argument alone cannot explain the length of an awaited result.
        // Explicit size arithmetic warrants review of the result's units and limits.
        int parameter = decodedOnly ? -1 :
            ParameterOrigin(extent, function, 0, allowCallDependencies: true, stopAtAwait: arithmetic < 0);
        var read = parameter < 0 ? ReadExtent(extent, node, function, receiver) : null;
        if (read is {} bytes) parameter = bytes.Parameter;
        if (parameter < 0 && read == null) return;
        var operands = Operands(("allocation", node), ("extent", extent), ("allocation_definition", function),
            ("input_parameter", parameter), ("allocation_receiver", receiver), ("read_fill", read?.Read ?? -1),
            ("decoded_length", read?.Decode ?? -1), ("length_buffer", read?.Buffer ?? -1),
            ("allocation_guard", read?.Guard ?? -1), ("reader_type", read?.ReaderType ?? -1));
        Marker(node, "rust-allocation-extent-review", Allocation, operands, ["CWE-789", "CWE-400"], "rust-allocation-extent");
        if (arithmetic >= 0)
            Marker(node, "rust-allocation-extent-arithmetic-review", Allocation,
                Operands(("allocation", node), ("arithmetic", arithmetic), ("input_parameter", parameter), ("allocation_definition", function)),
                ["CWE-190"], "allocation-extent-arithmetic");
    }

    private int SizeArithmetic(int expression, int depth)
    {
        if (depth >= BindingDepth) return -1;
        int n = ValueOrigin(expression);
        if (Kind(n) == "binary_expression" && Named(n, "operator") is "+" or "-" or "*" or "<<") return n;
        var call = Site(n);
        if (call.Method is "checked_add" or "checked_sub" or "checked_mul" or "checked_shl" or
            "saturating_add" or "saturating_sub" or "saturating_mul" or "wrapping_add" or "wrapping_sub" or "wrapping_mul") return n;
        return call.Receiver >= 0 && IsValueMethod(call.Method) ? SizeArithmetic(call.Receiver, depth + 1) : -1;
    }

    private int ParameterOrigin(int expression, int function, int depth, bool allowCallDependencies = false, bool stopAtAwait = false)
    {
        int n = Unwrap(expression, unwrapAwait: !stopAtAwait);
        if (depth >= BindingDepth || n < 0 || tree[n].End - tree[n].Start > 4096 || Function(n) != function) return -1;
        if (Kind(n) == "identifier")
        {
            if (Lookup(n, Text(n)) is not {} binding || !Stable(binding, n)) return -1;
            return Kind(binding.Site) == "parameter" && binding.Scope == function ? binding.Site :
                binding.Value >= 0 && !Children(binding.Site).Any(i => Kind(i) == "mutable_specifier") ?
                    ParameterOrigin(binding.Value, function, depth + 1, allowCallDependencies, stopAtAwait) : -1;
        }
        if (Kind(n) == "call_expression")
        {
            var call = Site(n);
            if (allowCallDependencies || IsValueMethod(call.Method) || call.Method is "len" or "try_into" or "saturating_add" or "checked_add" or "checked_mul")
            {
                int fromReceiver = ParameterOrigin(call.Receiver, function, depth + 1, allowCallDependencies, stopAtAwait);
                if (fromReceiver >= 0) return fromReceiver;
            }
            if (allowCallDependencies)
                foreach (int argument in call.Arguments)
                    if (ParameterOrigin(argument, function, depth + 1, true, stopAtAwait) is >= 0 and var origin) return origin;
            return -1;
        }
        if (Kind(n) == "field_expression") return ParameterOrigin(Field(n, "value"), function, depth + 1, allowCallDependencies, stopAtAwait);
        if (Kind(n) is "binary_expression" or "index_expression" or "unary_expression")
            foreach (int child in Children(n))
                if (ParameterOrigin(child, function, depth + 1, allowCallDependencies, stopAtAwait) is >= 0 and var origin) return origin;
        return -1;
    }

    private void CollectArchive(Call call, int function)
    {
        if (call.Arg(0) < 0) return;
        int n = call.Node;
        if (call.Method is "unpack" or "extract" or "unpack_in")
        {
            string type = Type(call.Receiver);
            bool extraction = type is "tar::Archive" or "zip::ZipArchive" or "zip::read::ZipArchive" && call.Method is "unpack" or "extract";
            bool entry = type == "tar::Entry" && call.Method is "unpack" or "unpack_in";
            if ((extraction || entry) && Reachable(n).State != "unreachable")
            {
                Marker(n, entry ? "rust-archive-entry-extraction-review" : "rust-archive-extraction-review", Archive,
                    Operands(("archive_operation", n), ("archive_receiver", call.Receiver), ("destination", call.Arg(0)),
                        ("archive_definition", function), ("archive_entry_name", ArchiveName(call.Arg(0), 0))),
                    ["CWE-22"], "rust-archive-extraction");
            }
            return;
        }

        if (!observations.TryGetValue(("rust-filesystem-write", n), out var write) || Reachable(n).State == "unreachable" ||
            !write.Operands.TryGetValue("path", out int destination) || ArchiveName(destination, 0) is not (>= 0 and var name)) return;
        Marker(n, "rust-archive-entry-write-review", Archive,
            Operands(("archive_operation", n), ("archive_entry_name", name), ("destination", destination), ("archive_definition", function)),
            ["CWE-22"], "rust-archive-extraction");
    }

    private int ArchiveName(int expression, int depth)
    {
        if (depth >= BindingDepth) return -1;
        int n = Unwrap(expression);
        if (Kind(n) == "identifier" && Lookup(n, Text(n)) is { Value: >= 0 } binding && Stable(binding, n))
            return ArchiveName(binding.Value, depth + 1);
        var call = Site(n);
        if (call.Receiver < 0) return -1;
        if (call.Method == "join" && PathType(Type(call.Receiver))) return ArchiveName(call.Arg(0), depth + 1);
        if (call.Method is "path" or "name" or "name_raw" && Type(call.Receiver) is "tar::Entry" or "zip::read::ZipFile") return n;
        return call.Arguments.Length == 0 && IsValueMethod(call.Method) ? ArchiveName(call.Receiver, depth + 1) : -1;
    }

    private static bool MemoryOperation(Call call, string canonical) => call.Method is
        "set_len" or "get_unchecked" or "get_unchecked_mut" or "add" or "sub" or "offset" or
        "assume_init" or "assume_init_ref" or "assume_init_mut" or "assume_init_read" or "assume_init_drop" ||
        canonical is "std::slice::from_raw_parts" or "std::slice::from_raw_parts_mut" or "core::slice::from_raw_parts" or
        "core::slice::from_raw_parts_mut" or "std::mem::transmute" or "core::mem::transmute" or
        "std::mem::transmute_copy" or "core::mem::transmute_copy";

    private void CollectMemory(Call call, string canonical, int function)
    {
        int n = call.Node, first = call.Arg(0), second = call.Arg(1);
        if (Reachable(n).State == "unreachable" || observations.ContainsKey((SliceSink, n)) ||
            Ancestor(n, "unsafe_block") >= 0 && CollectBufferPublication(call, function)) return;
        if (first < 0 && call.Receiver < 0) return;
        string type = Type(call.Receiver);
        int typeNode = LocalTypeNode(call.Receiver);
        string typeKind = Kind(typeNode);
        bool pointer = typeKind == "pointer_type" ||
            call.Method is "add" or "sub" or "offset" && PointerAcquisition(call.Receiver) >= 0;
        string? rule = (canonical, call.Method) switch
        {
            ("std::slice::from_raw_parts" or "std::slice::from_raw_parts_mut" or "core::slice::from_raw_parts" or "core::slice::from_raw_parts_mut", _)
                when second >= 0 && Visibility(function).Length != 0 && PointerParameter(first, function) >= 0 =>
                    "rust-safe-raw-memory-boundary-review",
            ("std::mem::transmute" or "core::mem::transmute" or "std::mem::transmute_copy" or "core::mem::transmute_copy", _) =>
                "rust-transmute-representation-review",
            (_, "set_len") when Vector(type) => "rust-vector-length-publication-review",
            (_, "get_unchecked" or "get_unchecked_mut") when Vector(type) || typeKind == "array_type" => "rust-unchecked-index-review",
            (_, "add" or "sub" or "offset") when pointer => "rust-pointer-offset-review",
            (_, "assume_init" or "assume_init_ref" or "assume_init_mut" or "assume_init_read" or "assume_init_drop")
                when type is "std::mem::MaybeUninit" or "core::mem::MaybeUninit" => "rust-assume-initialized-review",
            _ => null
        };
        if (rule == null || Ancestor(n, "unsafe_block") < 0) return;
        string cwe = rule switch
        {
            "rust-assume-initialized-review" => "CWE-457",
            "rust-transmute-representation-review" => "CWE-843",
            _ => "CWE-119"
        };
        Marker(n, rule, RawMemory, Operands(("operation", n), ("definition", function), ("receiver", call.Receiver),
            ("operand", first), ("extent", second), ("capacity", call.Arg(2)), ("receiver_type", typeNode)), [cwe], "rust-raw-memory-invariant");
    }

    private int LocalTypeNode(int n)
    {
        n = Unwrap(n);
        if (Kind(n) != "identifier" || Lookup(n, Text(n)) is not { Type: >= 0 } binding) return -1;
        int type = binding.Type;
        while (Kind(type) == "reference_type") type = Field(type, "type");
        return type;
    }

    private bool ByteSlice(int type) => Kind(type) == "array_type" &&
        Children(type).FirstOrDefault(-1) is >= 0 and var element && Text(element) == "u8";

    private void CollectParserIndex(int n)
    {
        if (!Admitted(n) || Reachable(n).State == "unreachable") return;
        int function = Function(n);
        if (Kind(function) != "function_item") return;
        var parts = Children(n).ToArray();
        if (parts.Length != 2 || ParameterOrigin(parts[0], function, 0) is not (>= 0 and var parameter)) return;
        int type = Field(parameter, "type");
        int referent = Field(type, "type");
        if (Kind(type) != "reference_type" || !ByteSlice(referent) || tree.Children(referent).Any(child => Kind(child) == ";")) return;
        ParserReview(n, parameter, function);
    }

    private void ParserReview(int node, int parameter, int function)
    {
        var operands = Operands(("parser_operation", node), ("input_parameter", parameter), ("parser_definition", function));
        if (CollectChunkCallerFacts(node, parameter, function, operands)) return;
        Marker(node, "rust-input-slice-boundary-review", Parser, operands, ["CWE-20", "CWE-248"], "input-backed-byte-parser");
    }

    private void CollectThreadAssertion(int n)
    {
        int trait = Field(n, "trait"), type = Field(n, "type");
        if (trait < 0 || type < 0 || !Admitted(n) || !tree.Children(n).Any(i => Kind(i) == "unsafe")) return;
        string identity = Canonical(n, Text(trait), localValue: false);
        if (identity is not ("Send" or "Sync" or "std::marker::Send" or "std::marker::Sync" or "core::marker::Send" or "core::marker::Sync")) return;
        string owner = Kind(type) == "generic_type" ? Named(type, "type") : Text(type);
        if (!declarations.TryGetValue(owner, out var declarationsForType)) return;
        var candidates = declarationsForType.Where(i => Kind(i) == "struct_item" && Inside(n, Scope(i))).ToArray();
        if (candidates.Length != 1) return;
        int declaration = candidates[0];
        int storage = Children(Field(declaration, "body")).FirstOrDefault(i => InteriorStorage(Field(i, "type")) ||
            Kind(type) == "generic_type" && Text(Field(i, "type")).Length == 1 &&
            Text(Field(type, "type_arguments")).Contains(Text(Field(i, "type")), StringComparison.Ordinal), -1);
        if (storage < 0) return;
        Marker(n, "rust-thread-safety-implementation-review", RawMemory,
            Operands(("thread_assertion", n), ("thread_trait", trait), ("thread_storage", storage), ("thread_owner_definition", declaration)),
            ["CWE-362"], "rust-thread-safety-obligation");
    }

    private bool InteriorStorage(int n)
    {
        string type = DeclaredType(n);
        return type is "std::cell::Cell" or "std::cell::RefCell" or "std::cell::UnsafeCell" or "core::cell::Cell" or
            "core::cell::RefCell" or "core::cell::UnsafeCell" or "std::rc::Rc" or "alloc::rc::Rc" || Kind(n) == "pointer_type";
    }

    private void CollectCredentialBoundary(Call call, int function)
    {
        if (call.Method == "unwrap" && Site(Unwrap(call.Receiver)) is { Method: "get" } getter &&
            ParameterOrigin(getter.Receiver, function, 0) is >= 0 and var parameter &&
            Kind(Field(parameter, "type")) == "reference_type" && ByteSlice(Field(Field(parameter, "type"), "type")))
            ParserReview(call.Node, parameter, function);

        if (call.Method != "insecure_disable_signature_validation" || Type(call.Receiver) != "jsonwebtoken::Validation" ||
            Kind(call.Receiver) != "identifier" || Lookup(call.Receiver, Text(call.Receiver)) is not {} binding) return;
        foreach (int n in calls)
        {
            if (n <= call.Node || Function(n) != function || !Admitted(n)) continue;
            var decode = Site(n);
            if (CallPath(decode) != "jsonwebtoken::decode" ||
                Unwrap(decode.Arg(2)) is not (>= 0 and var validation) || Kind(validation) != "identifier" ||
                Lookup(validation, Text(validation)) != binding || !Stable(binding, validation)) continue;
            Marker(n, "rust-jwt-verification-policy-review", "credential_material",
                Operands(("validation_change", call.Node), ("decode", n), ("validation", validation), ("definition", function)),
                ["CWE-347"], "rust-protocol-credential-obligation");
        }
    }

    private void Marker(int node, string rule, string capability, Dictionary<string, int> operands, string[] cwes, string tag) =>
        Synthetic(node, rule, "sensitive_operation", capability, operands, cwes, ["review-admission-marker", tag], engine: "mehscan bounded Rust review 1");
}
