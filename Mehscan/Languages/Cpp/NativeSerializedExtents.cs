namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string BlobEngine = "tree-sitter c-family serialized-blob extent relationship";
    private const string LoadedEngine = "tree-sitter c-family loaded-memory-extent relationship";
    private static readonly string[] BlobCwes = ["CWE-20", "CWE-125"];
    private static readonly string[] LoadedCwes = ["CWE-190", "CWE-680", "CWE-122"];

    private void CollectSerializedExtents(int scope, FunctionSites sites)
    {
        int body = Field(scope, "body");
        foreach (var copy in sites.Calls)
        {
            if (copy.Name.TrimStart(':') is not ("memcpy" or "memmove") || copy.Args.Length != 3 ||
                !StandardCopy(copy, out int argument, out int size) || Kind(Unwrap(size)) != "identifier" ||
                !Applicable(copy.Node)) continue;
            int extent = LocalInitializer(sites, size);
            int formula = Unwrap(Field(extent, "value"));
            if (!Is(Field(formula, "operator"), "*"u8) || !Covers(extent, copy.Node) || !Dominates(extent, copy.Node)) continue;
            var allocated = FindAllocation(sites, copy.Arg(0), size, copy.Node);
            if (allocated == null) continue;
            CollectBlob(body, sites, copy, argument, size, formula, allocated.Value);
            CollectLoadedSize(body, sites, copy, size, extent, formula, allocated.Value);
        }
    }

    private Call? FindAllocation(FunctionSites sites, int target, int extent, int use)
    {
        target = Unwrap(target);
        int binding = Kind(target) == "identifier" ? LocalInitializer(sites, target) : -1;
        int value = Field(binding, "value");
        if (binding < 0 && Kind(target) == "field_expression")
        {
            for (int i = sites.Changes.Count - 1; i >= 0; i--)
            {
                int assignment = sites.Changes[i];
                if (assignment >= use || !SameStorage(Field(assignment, "left"), target) || !Applicable(assignment)) continue;
                if (!Is(Field(assignment, "operator"), "="u8)) return null;
                binding = assignment;
                value = Field(assignment, "right");
                break;
            }
        }
        if (binding < 0 || !Covers(binding, use) || !Dominates(binding, use)) return null;
        value = Unwrap(value);
        if (Kind(value) == "cast_expression") value = Unwrap(Field(value, "value"));
        if (Kind(value) != "call_expression") return null;
        var allocation = Site(value);
        string allocator = allocation.Name.TrimStart(':');
        int slot = allocator switch { "malloc" or "allocate_bytes" or "alloc_bytes" => 0, "realloc" or "aligned_alloc" => 1, _ => -1 };
        if (slot < 0 || allocation.Args.Length != slot + 1 || !SameLocal(allocation.Arg(slot), extent) ||
            !Unchanged(sites, extent, value, use) || !Applicable(value)) return null;
        return allocation;
    }

    private bool SameStorage(int first, int second)
    {
        first = Unwrap(first);
        if (SameLocal(first, second)) return true;
        if (Kind(first) != "field_expression" || Kind(second) != "field_expression") return false;
        int a = Field(first, "field"), b = Field(second, "field");
        return a >= 0 && b >= 0 && tree.Text(a).SequenceEqual(tree.Text(b)) &&
            SameLocal(Field(first, "argument"), Field(second, "argument"));
    }

    private void CollectBlob(int body, FunctionSites sites, Call copy, int blob, int extent, int formula, Call allocation)
    {
        int binding = LocalInitializer(sites, blob);
        int loader = Unwrap(Field(binding, "value"));
        if (Kind(loader) == "cast_expression") loader = Unwrap(Field(loader, "value"));
        if (Kind(loader) != "call_expression" || !Covers(loader, copy.Node) || !Dominates(loader, copy.Node)) return;
        var load = Site(loader);
        string name = load.Name.ToLowerInvariant();
        if (load.Args.Length < 2 || !(name.Contains("read", StringComparison.Ordinal) || name.Contains("load", StringComparison.Ordinal)) ||
            !(name.Contains("blob", StringComparison.Ordinal) || name.Contains("buffer", StringComparison.Ordinal))) return;
        int length = -1;
        foreach (int argument in load.Args)
        {
            int address = Unwrap(argument);
            if (Kind(address) == "pointer_expression" && Is(Field(address, "operator"), "&"u8) &&
                Kind(Unwrap(Field(address, "argument"))) == "identifier")
                length = Unwrap(Field(address, "argument"));
        }
        var source = Observe(loader, "c-family-serialized-blob-load", "source", "serialized_blob_load", BlobCwes, ["native", "serialized-blob"],
            BlobEngine, [("blob", blob), ("loaded_length", length), ("loader", loader)]);
        if (length < 0) source.Captures["loaded_length"] = Match(loader) with { Text = "unavailable" };

        int check = -1;
        if (length >= 0)
            foreach (int branch in Within(body, "if_statement"))
            {
                if (branch <= binding || branch >= allocation.Node || !RejectGuard(branch, copy.Node)) continue;
                int condition = Unwrap(Field(branch, "condition"));
                int left = Field(condition, "left"), right = Field(condition, "right");
                if (!Is(Field(condition, "operator"), "!="u8) ||
                    !(SameLocal(left, length) && SameLocal(right, extent) || SameLocal(right, length) && SameLocal(left, extent)) ||
                    !Unchanged(sites, length, binding, copy.Node) || !Unchanged(sites, extent, branch, copy.Node) ||
                    !NoCallCanChange(sites, length, branch, copy.Node)) continue;
                check = branch;
                break;
            }

        var control = check < 0 ? null : Observe(check, "c-family-serialized-blob-length-validation", "validation", "serialized_blob_length_validation",
            BlobCwes, ["native", "exact-serialized-length-rejection"], BlobEngine,
            [("expected_extent", extent), ("loaded_length", length), ("mismatch_rejection", check)], [source.Id]);
        var sink = Observe(copy.Node, "c-family-fixed-layout-blob-copy", "sink", "serialized_blob_copy", BlobCwes,
            ["native", "fixed-layout-blob-copy"], BlobEngine, [("blob", blob), ("copy", copy.Node),
             ("destination_allocation", allocation.Node), ("expected_extent", extent), ("extent_computation", formula)],
            control == null ? [source.Id] : [source.Id, control.Id]);
        Relationship(source, sink, BlobCwes, "mehscan c-family serialized-blob extent relationship 1",
            "serialized_blob_length_not_matched_to_fixed_layout_extent", control,
            control == null ? [Step("ineffective_protection", source) with { EvidenceId = null }] : null, keySuffix: "\0CWE-125", depth: 1);
    }

    private void CollectLoadedSize(int body, FunctionSites sites, Call copy, int extent, int binding, int formula, Call allocation)
    {
        if (!Inside(formula, binding)) return;
        foreach (int scalar in Within(formula, "identifier"))
        {
            if (!DecodedLength(sites, scalar) || !ScalarInteger(scalar, out _, out _) ||
                !Unchanged(sites, scalar, LocalInitializer(sites, scalar), allocation.Node)) continue;
            int loader = Unwrap(Field(LocalInitializer(sites, scalar), "value"));
            if (!Covers(loader, copy.Node) || !Dominates(loader, copy.Node)) continue;
            var source = Observe(loader, "c-family-serialized-scalar-load", "source", "serialized_scalar_load", LoadedCwes,
                ["native", "serialized-scalar-load"], LoadedEngine, [("loaded_scalar", scalar), ("loader", loader)]);
            int guard = LoadedExtentGuard(body, sites, scalar, formula, binding);
            var proof = guard < 0 ? null : Observe(guard, "c-family-loaded-memory-extent-overflow-validation", "validation", "memory_extent_overflow_validation",
                LoadedCwes, ["native", "pre-allocation-extent-overflow-rejection"], LoadedEngine,
                [("rejecting_checks", guard), ("loaded_scalar", scalar), ("extent_operands", formula)], [source.Id]);
            var sink = Observe(Parent(binding), "c-family-loaded-memory-extent", "sink", "loaded_memory_extent", LoadedCwes,
                ["native", "same-allocation-and-copy-extent"], LoadedEngine, [("allocation", allocation.Node), ("extent", extent),
                 ("extent_computation", formula), ("memory_operation", copy.Node)], proof == null ? [source.Id] : [source.Id, proof.Id],
                operandFacts: DescribeExtentOperands(Parent(binding),
                    [("extent", extent), ("loaded_scalar", scalar), ("extent_computation", formula)]));
            string state = proof == null ? "unknown" : "protected";
            string key = proof == null ? "Unknown" : "Protected";
            string reason = "effective_operand_types_and_input_control_require_confirmation";
            PathStep[] steps = proof == null ? [Step("source", source), Step("sink", sink)] :
                [Step("source", source), Step("protection", proof), Step("sink", sink)];
            Paths.Add(new(EvidenceId.Hash("path_", $"{source.Id}\0{sink.Id}\0{key}\0CWE-680"),
                source.Id, sink.Id, sink.Capability, LoadedCwes, state, steps, proof == null ?
                    ["loaded_memory_extent_overflow_not_proven_absent", reason] : [reason],
                new("mehscan c-family loaded-memory-extent relationship 1", 1), proof == null ? null : [proof.Id]));
            break;
        }
    }

    private int LoadedExtentGuard(int body, FunctionSites sites, int scalar, int formula, int binding)
    {
        var factors = ProductFactors(formula).Where(n => !SameLocal(n, scalar)).Select(Text).Order(StringComparer.Ordinal).ToArray();
        foreach (int branch in Within(body, "if_statement"))
        {
            if (branch >= binding) break;
            if (!RejectGuard(branch, binding) || !Unchanged(sites, scalar, branch, binding)) continue;
            int maximum = CompareLimit(Unwrap(Field(branch, "condition")), scalar);
            int maxBinding = LocalInitializer(sites, maximum);
            int division = Unwrap(Field(maxBinding, "value"));
            if (!Is(Field(division, "operator"), "/"u8) || !Is(Unwrap(Field(division, "left")), "SIZE_MAX"u8)) continue;
            var denominators = ProductFactors(Unwrap(Field(division, "right"))).ToArray();
            if (!denominators.Select(Text).Order(StringComparer.Ordinal).SequenceEqual(factors)) continue;
            bool valid = denominators.All(n => Kind(n) == "sizeof_expression" ||
                Unsigned32Value(n) && Within(body, "if_statement").Any(check => check < maxBinding &&
                    RejectGuard(check, maxBinding) && ZeroTest(Field(check, "condition"), n) &&
                    Unchanged(sites, n, check, maxBinding)) &&
                Unchanged(sites, n, maxBinding, binding) && NoCallCanChange(sites, n, maxBinding, binding));
            if (valid) return branch;
        }
        return -1;
    }

    private IEnumerable<int> ProductFactors(int formula)
    {
        var pending = new Stack<int>();
        pending.Push(formula);
        while (pending.TryPop(out int last))
        {
            int n = Unwrap(last);
            if (Is(Field(n, "operator"), "*"u8))
            {
                pending.Push(Field(n, "right"));
                pending.Push(Field(n, "left"));
            }
            else if (n >= 0) yield return n;
        }
    }
}
