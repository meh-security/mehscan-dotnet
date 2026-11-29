namespace Mehscan;

internal sealed partial class RustDocument
{
    private readonly record struct CleanupGuard(int Model, int Construction, int Destructor, int RawDrop, int Storage);
    private readonly record struct CleanupRoute(int Definition, int Call, int Helper, int Metadata, CleanupGuard Guard);

    private void CollectPanicCleanupHelper(Call call, int function)
    {
        if (Kind(call.Receiver) != "self" || !SafeFunction(function) || Reachable(call.Node).State == "unreachable") return;
        int implementation = Ancestor(function, "impl_item");
        if (Field(implementation, "trait") >= 0 || Destructor(implementation) is not (>= 0 and var destructor)) return;
        if (FindCleanupRoute(call, function, implementation, 0) is not {} route) return;
        var guard = route.Guard;
        Marker(call.Node, "rust-panic-cleanup-helper-review", RawMemory,
            Operands(("cleanup_call", call.Node), ("cleanup_definition", function), ("metadata_helper_definition", route.Definition),
                ("metadata_helper_call", route.Call), ("destruction_helper", route.Helper), ("guard_definition", guard.Model),
                ("guard_construction", guard.Construction), ("guard_destructor", guard.Destructor), ("element_destruction", guard.RawDrop),
                ("owner_storage", guard.Storage), ("metadata_assignment_00", route.Metadata), ("owner_destructor", destructor)),
            ["CWE-415", "CWE-416"], "rust-panic-cleanup-obligation");
    }

    private CleanupRoute? FindCleanupRoute(Call call, int function, int implementation, int depth)
    {
        if (depth >= 4 || CallDefinition(call) is not {} target || target.Document != this ||
            Ancestor(target.Node, "impl_item") != implementation || target.Node == function) return null;

        if (ScopedCleanupGuard(target.Node) is {} guard)
        {
            int container = Field(guard.Storage, "value");
            foreach (int update in FollowingCleanupWrites(call.Node))
            {
                int left = Field(update, "left");
                if (Kind(left) != "field_expression" || Named(left, "field") == Named(guard.Storage, "field") ||
                    Compact(Text(Field(left, "value"))) != Compact(Text(container)) || !call.Arguments.Any(a => SameValue(a, left)) ||
                    ReceiverMember(left, 0) is not {} member ||
                    member.Document.DeclaredType(member.Document.Field(member.Node, "type")) != "usize") continue;

                if (writes.Any(n => Function(n) == target.Node && Kind(Field(n, "left")) == "field_expression" &&
                    Compact(Text(Field(Field(n, "left"), "value"))) == Compact(Text(container)))) return null;
                return new(function, call.Node, target.Node, update, guard);
            }
        }
        foreach (var forward in CallsIn(target.Node))
            if (Kind(forward.Receiver) == "self" && FindCleanupRoute(forward, target.Node, implementation, depth + 1) is {} route)
                return route;
        return null;
    }

    private IEnumerable<int> FollowingCleanupWrites(int node)
    {
        int statement = node, block = Parent(node);
        while (Kind(block) is "expression_statement" or "unsafe_block" || Kind(block) == "block" && Kind(Parent(block)) == "unsafe_block" &&
            Children(block).LastOrDefault(-1) == statement)
        {
            statement = block;
            block = Parent(block);
        }
        if (Kind(block) != "block") yield break;
        foreach (int sibling in Children(block))
        {
            if (sibling <= statement || Kind(sibling) == "empty_statement") continue;
            int update = UnwrapStatement(sibling);
            if (Kind(update) is not ("assignment_expression" or "compound_assignment_expr")) yield break;
            yield return update;
        }
    }

    private CleanupGuard? ScopedCleanupGuard(int function)
    {
        int body = Field(function, "body");
        foreach (int binding in Children(body))
        {
            if (Kind(binding) != "let_declaration" || !Admitted(binding)) continue;
            var constructor = Site(Field(binding, "value"));
            if (Kind(constructor.Function) != "identifier" || constructor.Arguments.Length != 1 ||
                LocalDeclaration(constructor.Node, constructor.Method, "struct_item") is not (>= 0 and var guard) || Parent(guard) != body)
                continue;
            int pattern = Field(binding, "pattern");
            if (Kind(pattern) != "identifier" || Within(body, "identifier").Any(n => n > binding && !Inside(n, binding) &&
                Lookup(n, Text(n))?.Name == pattern)) continue;
            if (Children(Field(guard, "body")).Take(2).ToArray() is not [var borrow] || !MutableType(borrow)) continue;
            int drop = -1, destruction = -1;
            foreach (int item in Children(body))
            {
                if (Kind(item) != "impl_item" || ImplOwner(item) != constructor.Method || Destructor(item) != item) continue;
                int method = Children(Field(item, "body")).FirstOrDefault(n => Named(n, "name") == "drop", -1);
                foreach (var release in CallsIn(method))
                {
                    if (release.Arguments.Length != 1 || CallPath(release) is not ("std::ptr::drop_in_place" or "core::ptr::drop_in_place") ||
                        !tree.Text(release.Arg(0)).StartsWith("self.0"u8)) continue;
                    drop = item;
                    destruction = release.Node;
                    break;
                }
            }
            if (drop < 0) continue;

            int storage = GuardStorage(constructor.Arg(0), function);
            if (storage >= 0) return new(guard, constructor.Node, drop, destruction, storage);
        }
        return null;
    }

    private bool MutableType(int node) => Kind(node) == "reference_type" &&
        Children(node).Any(n => Kind(n) == "mutable_specifier");

    private int GuardStorage(int argument, int function)
    {
        int value = Unwrap(argument), slot = -1;
        if (Kind(value) == "identifier" && Lookup(value, Text(value)) is {} binding)
        {
            if (Kind(binding.Site) != "let_declaration" || !Stable(binding, value)) return -1;
            int pattern = Field(binding.Site, "pattern");
            if (Kind(pattern) == "tuple_pattern")
            {
                slot = Array.IndexOf(Children(pattern).ToArray(), binding.Name);
                if (slot < 0) return -1;
            }
            else if (Kind(pattern) != "identifier") return -1;
            value = binding.Value >= 0 ? binding.Value : Field(binding.Site, "value");
        }
        return GuardSlice(value, slot, function, 0);
    }

    private int GuardSlice(int value, int slot, int function, int depth)
    {
        if (depth >= BindingDepth) return -1;
        if (Kind(value) == "if_expression")
        {
            int yes = GuardSlice(Field(value, "consequence"), slot, function, depth + 1);
            int no = GuardSlice(Children(Field(value, "alternative")).FirstOrDefault(-1), slot, function, depth + 1);
            return SameValue(yes, no) ? yes : -1;
        }
        if (Kind(value) == "block") return GuardSlice(Children(value).LastOrDefault(-1), slot, function, depth + 1);
        if (slot >= 0)
            return Kind(value) == "tuple_expression" ? GuardSlice(Children(value).Skip(slot).FirstOrDefault(-1), -1, function, depth + 1) : -1;
        int slice = Unwrap(value);
        if (!MutableReference(value) || Kind(slice) != "index_expression" ||
            Children(slice).ToArray() is not [var storage, var range] || Kind(range) != "range_expression" ||
            Kind(storage) != "field_expression" || !tree.Text(storage).StartsWith("self."u8) || Function(storage) != function) return -1;
        return storage;
    }
}
