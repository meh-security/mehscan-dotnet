namespace Mehscan;

internal sealed partial class RustDocument
{
    private static bool CopyOperation(string canonical) => canonical is "std::ptr::copy" or "std::ptr::copy_nonoverlapping" or
        "core::ptr::copy" or "core::ptr::copy_nonoverlapping";

    private bool OwnedBuffer(string type) => Vector(type) || type is "std::boxed::Box" or "alloc::boxed::Box";

    private bool OwnedType(int type) => Kind(type) != "reference_type" &&
        (OwnedBuffer(DeclaredType(type)) || Canonical(type, TypeSpelling(type), localValue: false) is "Box" or "std::boxed::Box" or "alloc::boxed::Box");

    private int PointerAcquisition(int expression, int depth = 0)
    {
        if (depth >= BindingDepth) return -1;
        var pointer = Site(ValueOrigin(expression));
        if (pointer.Method is "cast" or "cast_const" or "cast_mut" or "add" or "sub" or "offset" or "wrapping_add")
            return PointerAcquisition(pointer.Receiver, depth + 1);
        return pointer.Method is "as_ptr" or "as_mut_ptr" && pointer.Arguments.Length == 0 &&
            (Kind(LocalTypeNode(pointer.Receiver)) == "array_type" || OwnedBuffer(Type(pointer.Receiver))) ? pointer.Node : -1;
    }

    private int PointerParameter(int pointer, int function)
    {
        int origin = ValueOrigin(pointer);
        if (Kind(LocalTypeNode(origin)) == "pointer_type") return ParameterOrigin(origin, function, 0);
        int acquisition = PointerAcquisition(origin);
        int receiver = Site(acquisition).Receiver;
        return Kind(LocalTypeNode(receiver)) == "array_type" ? ParameterOrigin(receiver, function, 0) : -1;
    }

    private void CollectRawOwnership(Call call, string canonical, int function)
    {
        bool reconstruct = canonical is "alloc::vec::Vec::from_raw_parts" or "std::vec::Vec::from_raw_parts" ||
            canonical == "Vec::from_raw_parts" && PreludeVec(call.Node);
        bool copy = CopyOperation(canonical);
        if (!reconstruct && !copy)
        {
            if (call.Arguments.Length > 0 && Kind(call.Arg(0)) == "reference_expression" &&
                Named(function, "return_type") == "Self") CollectOwnedCopyHelper(call, function);
            return;
        }
        int n = call.Node;
        if (call.Arguments.Length != 3 || SafeFunction(function) && Ancestor(n, "unsafe_block") < 0 ||
            Reachable(n).State == "unreachable") return;

        var origin = VectorPointerOrigin(call.Arg(0));
        if (reconstruct && origin is {} owner)
        {
            var operands = Operands(("reconstruction", n), ("pointer", call.Arg(0)), ("length_operand", call.Arg(1)),
                ("capacity_operand", call.Arg(2)), ("pointer_acquisition", owner.Acquisition),
                ("owned_source", owner.Receiver), ("definition", function));
            Marker(n, "rust-vector-metadata-review", RawMemory, operands, ["CWE-119"], "rust-raw-memory-invariant");
            CollectVectorOwnership(call, function);
            if (Kind(call.Arg(0)) == "type_cast_expression" || Site(ValueOrigin(call.Arg(0))).Method == "cast")
                Marker(n, "rust-vector-layout-review", RawMemory, operands, ["CWE-704"], "rust-raw-memory-invariant");
            return;
        }
        if (!copy) return;

        int source = PointerParameter(call.Arg(0), function), target = PointerParameter(call.Arg(1), function);
        if (SafeFunction(function) && Visibility(function).Length != 0 && source >= 0)
        {
            var destination = VectorPointerOrigin(call.Arg(1));
            if (target >= 0 || destination != null)
                Marker(n, "rust-raw-copy-range-review", RawMemory, Operands(("copy_operation", n), ("copy_source_parameter", source),
                    ("copy_target_parameter", target), ("copy_destination_owner", destination?.Receiver ?? -1),
                    ("copy_count", call.Arg(2)), ("definition", function)), ["CWE-119"], "rust-raw-memory-invariant");
        }
        if (origin is { ManuallyDropped: false } owned && OwnedType(Field(function, "return_type")))
            Marker(n, "rust-owned-buffer-copy-review", RawMemory,
                Operands(("copy_operation", n), ("owned_source", owned.Receiver), ("copy_count", call.Arg(2)), ("definition", function)),
                ["CWE-415"], "rust-raw-memory-invariant");
    }

    private void CollectOwnedCopyHelper(Call call, int function)
    {
        if (!SafeFunction(function) || Reachable(call.Node).State == "unreachable" ||
            Destructor(Ancestor(function, "impl_item")) is not (>= 0 and var destructor) ||
            CallDefinition(call) is not {} helper) return;
        var doc = helper.Document;
        if (doc.Kind(doc.Field(helper.Node, "return_type")) != "pointer_type") return;
        var parameters = doc.Children(doc.Field(helper.Node, "parameters")).Where(n => doc.Kind(n) == "parameter").ToArray();
        for (int i = 0; i < Math.Min(parameters.Length, call.Arguments.Length); i++)
        {
            int argument = call.Arg(i);
            int value = ValueOrigin(argument);
            if (Kind(argument) != "reference_expression" || Kind(value) != "identifier" ||
                Lookup(value, Text(value)) is not {} binding || !OwnedType(binding.Type) && !OwnedBuffer(Type(value))) continue;
            foreach (var copy in doc.CallsIn(helper.Node))
            {
                if (!CopyOperation(doc.CallPath(copy)) || doc.PointerParameter(copy.Arg(0), helper.Node) != parameters[i]) continue;
                var operands = Operands(("owned_source", argument), ("copy_helper_call", call.Node),
                    ("destination_owner_drop", destructor), ("definition", function));
                AddEvidence(call.Node, "rust-owned-buffer-copy-review", "sensitive_operation", RawMemory, operands, ["CWE-415"],
                    ["review-admission-marker", "rust-raw-memory-invariant"], "medium", "mehscan bounded Rust review 1", 1, null,
                    new() { ["copy_helper_definition"] = doc.Match(helper.Node), ["copy_operation"] = doc.Match(copy.Node) });
                return;
            }
        }
    }

    private int Destructor(int implementation)
    {
        if (implementation < 0) return -1;
        string owner = ImplOwner(implementation);
        int destructor = -1;
        foreach (int n in Children(Scope(implementation)))
        {
            if (Kind(n) != "impl_item" || ImplOwner(n) != owner || !Admitted(n)) continue;
            int trait = Field(n, "trait");
            if (trait < 0 || Canonical(trait, Text(trait), localValue: false) is not ("Drop" or "std::ops::Drop" or "core::ops::Drop")) continue;
            if (destructor >= 0) return -1;
            destructor = n;
        }
        return destructor;
    }
}
