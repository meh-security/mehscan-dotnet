namespace Mehscan;

internal sealed partial class RustDocument
{
    private const string SliceEngine = "mehscan rust raw-slice non-null relationship 1";
    private const string SliceSource = "rust-null-initialized-slice-field";
    private const string SliceSink = "rust-nullable-field-raw-slice";
    private const string SliceControl = "rust-raw-slice-non-null-validation";
    private static readonly string[] NullCwe = ["CWE-476"];
    private static readonly string[] SliceTags = ["rust", "raw-slice-non-null", "invariant:non-null-only", "initial-state:possible-not-executed"];

    private void CollectRawSlices()
    {
        if (source.Bytes.AsSpan().IndexOf("from_raw_parts"u8) < 0) return;
        var states = new Dictionary<(int Owner, string Field), List<(int Null, int Constructor)>>();
        foreach (int function in functions)
        {
            if (!SafeFunction(function) || !Admitted(function) || Named(function, "return_type") != "Self") continue;
            int impl = Ancestor(function, "impl_item");
            int owner = SliceOwner(impl);
            if (owner < 0) continue;
            int block = Field(function, "body");
            if (block < 0) continue;
            foreach (int n in Children(block))
            {
                // Only direct returned Self initializers establish an initial object state.
                int value = Kind(n) == "expression_statement" ? Children(n).FirstOrDefault(-1) : n;
                if (Kind(value) == "return_expression") value = Children(value).FirstOrDefault(-1);
                if (Kind(value) != "struct_expression" || Named(value, "name") != "Self") continue;
                foreach (int initializer in Children(Field(value, "body")))
                {
                    int pointer = Unwrap(Field(initializer, "value"));
                    var call = Site(pointer);
                    if (!Admitted(pointer) || call.Function < 0 || call.Arguments.Length != 0 || CallPath(call) is not
                        ("std::ptr::null" or "std::ptr::null_mut" or "core::ptr::null" or "core::ptr::null_mut")) continue;
                    string field = Named(initializer, "field");
                    if (field.Length == 0) continue;
                    var key = (owner, field);
                    if (!states.TryGetValue(key, out var initializers)) states.Add(key, initializers = []);
                    initializers.Add((pointer, function));
                }
            }
        }

        foreach (int n in calls)
        {
            var call = Site(n);
            if (call.Arguments.Length != 2 || call.Receiver >= 0 ||
                CallPath(call) is not ("std::slice::from_raw_parts" or "core::slice::from_raw_parts" or
                    "std::slice::from_raw_parts_mut" or "core::slice::from_raw_parts_mut") ||
                !SafeFunction(Function(n)) || Available(n).State != "always") continue;
            int pointer = Unwrap(call.Arg(0));
            if (Kind(pointer) != "field_expression" || Named(pointer, "value") != "self") continue;
            string field = Named(pointer, "field");
            int owner = SliceOwner(Ancestor(n, "impl_item"));
            if (owner < 0 || !states.TryGetValue((owner, field), out var origins)) continue;
            int function = Function(n);
            if (writes.Any(i => i < n && Function(i) == function && SameSelfField(Field(i, "left"), field))) continue;
            int guard = SliceGuard(n, field);
            var sourceIds = new List<string>(origins.Count);
            foreach (var origin in origins)
            {
                Synthetic(origin.Null, SliceSource, "source", "raw_null_pointer_state",
                    Operands(("null_value", origin.Null), ("constructor", origin.Constructor), ("owner_type", owner)),
                    NullCwe, SliceTags, "high", SliceEngine);
                sourceIds.Add(observations[(SliceSource, origin.Null)].Evidence.Id);
            }
            if (guard >= 0)
                Synthetic(guard, SliceControl, "validation", "raw_slice_non_null_validation", Operands(("non_null_check", guard)),
                    NullCwe, SliceTags, "high", SliceEngine);
            var protectedBy = guard >= 0 ? observations[(SliceControl, guard)].Evidence : null;
            if (protectedBy != null) sourceIds.Add(protectedBy.Id);
            AddEvidence(n, SliceSink, "sink", "rust_raw_slice_construction", Operands(("pointer", call.Arg(0)),
                ("length", call.Arg(1)), ("safe_accessor", function), ("owner_type", owner), ("slice_function", call.Function)),
                NullCwe, SliceTags, "high", SliceEngine, 1, [..sourceIds]);
            var sink = observations[(SliceSink, n)].Evidence;
            foreach (var origin in origins)
                AddRawSlicePath(observations[(SliceSource, origin.Null)].Evidence, sink, protectedBy);
        }
    }

    private int SliceOwner(int impl)
    {
        if (impl < 0 || Field(impl, "trait") >= 0 || Field(impl, "type_parameters") >= 0) return -1;
        string type = Named(impl, "type");
        if (!declarations.TryGetValue(type, out var items)) return -1;
        int result = -1;
        foreach (int item in items)
        {
            if (Kind(item) != "struct_item" || Scope(item) != Scope(impl) || Field(item, "type_parameters") >= 0) continue;
            if (result >= 0) return -1;
            result = item;
        }
        return result;
    }

    private bool SameSelfField(int node, string field) => Kind(node) == "field_expression" &&
        Named(node, "value") == "self" && Named(node, "field") == field;

    private int SliceGuard(int call, string field)
    {
        for (int child = call, parent = Parent(child); parent >= 0; child = parent, parent = Parent(child))
        {
            if (Kind(parent) != "if_expression" || child != Field(parent, "consequence")) continue;
            int condition = Unwrap(Field(parent, "condition"));
            if (Kind(condition) != "unary_expression" || !tree.Children(condition).Any(n => Kind(n) == "!")) continue;
            var test = Site(Unwrap(Children(condition).FirstOrDefault(-1)));
            if (test.Method == "is_null" && SameSelfField(test.Receiver, field) && Admitted(condition) && Available(condition).State == "always") return condition;
        }
        return -1;
    }

    private void AddRawSlicePath(RustEvidence initial, RustEvidence sink, RustEvidence? protection)
    {
        string state = protection == null ? "Unknown" : "Protected";
        List<PathStep> steps = [new("source", initial.Location, initial.Id)];
        if (protection != null) steps.Add(new("protection", protection.Location, protection.Id));
        steps.Add(new("sink", sink.Location, sink.Id));
        Paths.Add(new(EvidenceId.Hash("path-", $"{initial.Id}\0{sink.Id}\0{state}"), initial.Id, sink.Id, sink.Capability,
            NullCwe, state.ToLowerInvariant(), [..steps],
            protection == null ? ["possible_null_safe_state_reaches_raw_slice", "constructor_to_accessor_runtime_applicability_requires_review"] : null,
            new(SliceEngine, 2), protection == null ? null : [protection.Id]));
    }
}
