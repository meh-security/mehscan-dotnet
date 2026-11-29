namespace Mehscan;

internal sealed partial class RustDocument
{
    private const string BufferPublication = "rust-buffer-initialized-prefix-review-marker";
    private record struct VectorPointer(int Receiver, int Acquisition, int Offset, bool ManuallyDropped);

    private VectorPointer? VectorPointerOrigin(int expression, int depth = 0)
    {
        if (depth >= BindingDepth) return null;
        int node = ValueOrigin(expression);
        var call = Site(node);
        if (call.Receiver < 0) return null;
        if (call.Method is "cast" or "cast_mut" or "cast_const")
            return VectorPointerOrigin(call.Receiver, depth + 1);
        if (call.Method is "add" or "offset" or "wrapping_add" && call.Arg(0) >= 0 &&
            VectorPointerOrigin(call.Receiver, depth + 1) is { Offset: < 0 } previous)
            return previous with { Offset = call.Arg(0) };

        if (call.Method is not ("as_ptr" or "as_mut_ptr") || call.Arguments.Length != 0) return null;
        if (Vector(Type(call.Receiver))) return new(call.Receiver, node, -1, false);
        int receiver = ValueOrigin(call.Receiver);
        if (Site(receiver) is { Method: "spare_capacity_mut", Receiver: >= 0 } spare)
            receiver = spare.Receiver;
        if (Vector(Type(receiver))) return new(receiver, node, -1, false);
        var source = Site(PeelValueWrappers(receiver));
        if (CallPath(source) is "std::mem::ManuallyDrop::new" or "core::mem::ManuallyDrop::new" && Vector(Type(source.Arg(0))))
            return new(source.Arg(0), node, -1, true);
        return null;
    }

    private void CollectVectorOwnership(Call call, int function)
    {
        int pointer = call.Arg(0), length = call.Arg(1), capacity = call.Arg(2);
        if (capacity < 0 || VectorPointerOrigin(pointer) is not {} origin || origin.ManuallyDropped) return;
        if (CallsIn(function).Any(c => c.Node > origin.Acquisition && c.Node < call.Node && Inside(call.Node, Scope(c.Node)) &&
            CallPath(c) is "std::mem::forget" or "core::mem::forget" && SameValue(c.Arg(0), origin.Receiver))) return;

        Marker(call.Node, "rust-vector-ownership-review", RawMemory,
            Operands(("reconstruction", call.Node), ("pointer", pointer), ("length", length), ("capacity", capacity),
                ("pointer_acquisition", origin.Acquisition), ("original_owner", origin.Receiver), ("definition", function)),
            ["CWE-415"], "rust-raw-memory-invariant");
    }

    private bool CollectBufferPublication(Call publication, int function)
    {
        if (publication.Method != "set_len" || publication.Arguments.Length != 1 || !Vector(Type(publication.Receiver))) return false;
        int receiver = publication.Receiver, length = publication.Arg(0);
        var initializer = Site(ValueOrigin(receiver));
        int capacity = initializer.Method == "with_capacity" && Vector(Type(initializer.Node)) ? initializer.Node : -1;
        int write = -1, writeCount = -1, pointer = -1;
        foreach (var call in CallsIn(function))
        {
            if (call.Node >= publication.Node) break;
            if (Scope(call.Node) != Scope(publication.Node) || Available(call.Node).State != "always") continue;
            var canonical = CallPath(call);
            int destination = canonical switch
            {
                "std::ptr::copy_nonoverlapping" or "core::ptr::copy_nonoverlapping" or "std::ptr::copy" or "core::ptr::copy" => call.Arg(1),
                "std::ptr::write_bytes" or "core::ptr::write_bytes" => call.Arg(0),
                _ when call.Method == "write_bytes" => call.Receiver,
                _ => -1
            };
            if (VectorPointerOrigin(destination) is not { Offset: < 0 } origin || !SameValue(origin.Receiver, receiver)) continue;
            write = call.Node;
            writeCount = call.Method == "write_bytes" && call.Receiver >= 0 ? call.Arg(1) : call.Arg(2);
            pointer = origin.Acquisition;
        }

        // Directly sized storage or an actual same-owner write is required to
        // ask about a prefix. A bare set_len stays in the generic memory pass.
        if (write < 0 && (capacity < 0 || !SameValue(initializer.Arg(0), length))) return false;
        if (capacity < 0 && write >= 0 && CopyOperation(CallPath(Site(write))) &&
            VectorPointerOrigin(Site(write).Arg(0)) != null) return false;
        if (write >= 0 && CallsIn(function).Any(c => c.Node > write && c.Node < publication.Node && SameValue(c.Receiver, receiver) &&
            c.Method is "reserve" or "reserve_exact" or "resize" or "resize_with" or "shrink_to_fit" or "insert" or "push"))
            return false;
        Marker(publication.Node, BufferPublication, "buffer_length_publication",
            Operands(("length_effect", publication.Node), ("published_extent", length), ("buffer_owner", receiver),
                ("capacity_witness", capacity), ("initialization_effect", write), ("initialized_extent", writeCount),
                ("pointer_acquisition", pointer), ("helper_definition", function)), ["CWE-457", "CWE-119"],
            "rust-buffer-initialized-prefix");
        return true;
    }

    private void CollectCapacityReuse(int branch)
    {
        int condition = Field(branch, "condition");
        if (Kind(condition) != "binary_expression" || Named(condition, "operator") is not ("<=" or "<" or ">=" or ">")) return;
        var capacity = Site(ValueOrigin(Field(condition, "right")));
        int sum = ValueOrigin(Field(condition, "left"));
        if (capacity.Method != "capacity")
        {
            capacity = Site(ValueOrigin(Field(condition, "left")));
            sum = ValueOrigin(Field(condition, "right"));
        }
        if (capacity.Method != "capacity" || !Vector(Type(capacity.Receiver)) || Kind(sum) != "binary_expression" || Named(sum, "operator") != "+") return;
        int first = Field(sum, "left"), second = Field(sum, "right");
        var offset = Site(ValueOrigin(first));
        int extent = second;
        if (offset.Method != "offset_from") { offset = Site(ValueOrigin(second)); extent = first; }
        if (offset.Method != "offset_from" || FieldSelection(offset.Receiver) < 0 ||
            VectorPointerOrigin(offset.Arg(0)) is not {} pointer || !SameValue(pointer.Receiver, capacity.Receiver)) return;
        int consequence = Field(branch, "consequence");
        foreach (int publication in Within(consequence, "assignment_expression"))
        {
            int field = Field(publication, "left");
            if (Kind(field) != "field_expression" || !SameValue(Field(field, "value"), Field(FieldSelection(offset.Receiver), "value")) ||
                !SameValue(Field(publication, "right"), extent)) continue;
            if (ReceiverMember(field, 0) is not {} member || member.Document.DeclaredType(member.Document.Field(member.Node, "type")) != "usize") continue;
            Marker(condition, "rust-capacity-reuse-overflow-review", RawMemory,
                Operands(("capacity_comparison", condition), ("backing_capacity", capacity.Node), ("extent_arithmetic", sum),
                    ("requested_extent", extent), ("view_offset", offset.Node), ("backing_pointer", pointer.Acquisition),
                    ("extent_publication", publication), ("reuse_definition", Function(branch))), ["CWE-190", "CWE-119"],
                "rust-capacity-reuse");
            break;
        }
    }

    private int FieldSelection(int expression)
    {
        int n = ValueOrigin(expression);
        if (Kind(n) == "field_expression") return n;
        var call = Site(n);
        return call.Method == "as_ptr" && Kind(ValueOrigin(call.Receiver)) == "field_expression" ? ValueOrigin(call.Receiver) : -1;
    }
}
