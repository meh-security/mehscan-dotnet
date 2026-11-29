namespace Mehscan;

internal sealed partial class RustDocument
{
    private void CollectPanicCleanup(Call call, string canonical, int function)
    {
        if (canonical is not ("std::ptr::drop_in_place" or "core::ptr::drop_in_place") || call.Arguments.Length != 1 ||
            Ancestor(call.Node, "unsafe_block") < 0) return;
        int ownerImpl = Ancestor(function, "impl_item");
        if (ownerImpl < 0 || Field(ownerImpl, "trait") >= 0) return;
        string ownerName = ImplOwner(ownerImpl);
        if (!declarations.TryGetValue(ownerName, out var items)) return;
        var owners = items.Where(n => Kind(n) == "struct_item" && Scope(n) == Scope(ownerImpl) && Admitted(n)).Take(2).ToArray();
        if (owners.Length != 1) return;
        int owner = owners[0];

        int pointer = Unwrap(call.Arg(0));
        while (Site(pointer) is { Receiver: >= 0, Method: "add" or "offset" or "cast" } step)
        {
            // A receiver is always a smaller subtree than its call.
            pointer = Unwrap(step.Receiver);
        }
        if (Kind(pointer) != "field_expression" || Named(pointer, "value") != "self") return;
        string field = Named(pointer, "field");
        var members = Children(Field(owner, "body")).ToArray();
        int storage = members.FirstOrDefault(n => Named(n, "name") == field &&
            Kind(Field(n, "type")) is "pointer_type" or "array_type", -1);
        if (storage < 0) return;

        int update = writes.FirstOrDefault(n => Function(n) == function && Admitted(n) &&
            Kind(Field(n, "left")) == "field_expression" && Named(Field(n, "left"), "value") == "self" &&
            members.Any(member => Named(member, "name") == Named(Field(n, "left"), "field") &&
                DeclaredType(Field(member, "type")) is "usize" or "isize" or "u64" or "u32" or "u16" or "u8"), -1);
        if (update < 0) return;

        int destructor = -1;
        foreach (int n in Children(Scope(ownerImpl)))
        {
            if (Kind(n) != "impl_item" || ImplOwner(n) != ownerName || !Admitted(n)) continue;
            int trait = Field(n, "trait");
            if (trait < 0 || Canonical(trait, Text(trait), localValue: false) is not ("Drop" or "std::ops::Drop" or "core::ops::Drop")) continue;
            if (destructor >= 0) return;
            destructor = n;
        }
        if (destructor < 0) return;
        Marker(call.Node, "rust-panic-cleanup-metadata-review", RawMemory,
            Operands(("destruction", call.Node), ("metadata_assignment", update), ("owner_storage", storage),
                ("owner_destructor", destructor), ("cleanup_definition", function)), ["CWE-415", "CWE-416"], "rust-panic-cleanup-obligation");
    }

    private string ImplOwner(int n)
    {
        int type = Field(n, "type");
        return Kind(type) == "generic_type" ? Named(type, "type") : Text(type);
    }
}
