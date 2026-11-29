namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string AllocationExtentEngine = "tree-sitter c-family allocation-size relationship";
    private static readonly string[] AllocationExtentCwes = ["CWE-190", "CWE-680"];

    private void CollectArchitectureExtents(FunctionSites sites)
    {
        foreach (var allocation in sites.Calls)
        {
            if (!OwnershipApi(allocation, "alloc", "realloc") || !Applicable(allocation.Node)) continue;
            foreach (int operand in allocation.Args)
            {
                int use = Unwrap(operand);
                if (Is(Field(use, "operator"), "+"u8)) use = Unwrap(Field(use, "left"));
                if (!IntegerType(use, out int type, out _) || !IsSizeType(type)) continue;
                var (computation, value) = AssignedValue(sites, use);
                if (computation < 0 || Kind(computation) != "assignment_expression" || !NoCallCanChange(sites, use, computation, allocation.Node)) continue;
                int macro = Within(value, "call_expression").Prepend(value).FirstOrDefault(node =>
                    Kind(node) == "call_expression" && MacroConsumesSize(Site(node), use), -1);
                if (macro < 0) continue;
                int prior = Site(macro).Args.FirstOrDefault(arg => SameLocal(use, arg), -1);
                var (aligned, alignment) = AssignedValue(sites, Unwrap(prior));
                if (aligned < 0 || !Is(Field(Unwrap(alignment), "operator"), "&"u8) ||
                    !Is(Field(Unwrap(Field(Unwrap(alignment), "left")), "operator"), "+"u8) ||
                    !NoCallCanChange(sites, use, aligned, macro)) continue;
                int member = Within(alignment, "field_expression").FirstOrDefault(n => TryStateMember(n, out _), -1);
                if (member >= 0)
                    EmitArchitectureExtent(allocation, operand, use, aligned, member, computation, value, macro, sites);
            }
        }
    }

    private bool MacroConsumesSize(Call call, int use)
    {
        if (!NativeCallIndex.Identifier(call.Name) || !call.Args.Any(arg => SameLocal(use, arg))) return false;
        int definition = Names.BindingDeclaration(call.Node, call.Name);
        return Kind(definition) == "preproc_function_def" && Available(definition).State == "always" &&
            Field(definition, "value") is >= 0 and var expansion && tree.Text(expansion).Contains((byte)'*');
    }

    private void EmitArchitectureExtent(Call allocation, int operand, int use, int aligned, int member,
        int computation, int value, int macro, FunctionSites sites)
    {
        var origin = Observe(aligned, "c-family-architecture-sized-input", "source", "architecture_size_input",
            AllocationExtentCwes, ["native", "architecture-width-sensitive"], AllocationExtentEngine,
            [("input_member", Field(member, "field")), ("aligned_input", aligned)]);
        var guard = FindArchitectureGuard(sites, use, aligned, computation);
        bool protectedExtent = guard != null && ProvesArchitectureExtent(guard.Value.Maximum, macro, use, value, operand);
        var validation = guard is {} check ? Observe(check.Rejection, "c-family-architecture-size-validation", "validation",
            "architecture_size_validation", AllocationExtentCwes,
            ["native", protectedExtent ? "architecture-limit:validated" : "architecture-limit:partial"], AllocationExtentEngine,
            [("architecture_bound", check.Bound), ("rejecting_use", check.Rejection), ("error_flag", check.Flag)], [origin.Id]) : null;
        var sink = Observe(computation, "c-family-allocation-size-computation", "sink", "allocation_size_computation",
            AllocationExtentCwes, ["native", "macro-derived-allocation-size", "value-handoff:same-size-local"], AllocationExtentEngine,
            [("allocation_size", use), ("input_member", Field(member, "field")), ("aligned_input", aligned),
                ("size_macro", macro), ("size_computation", computation), ("allocation", allocation.Node)],
            validation == null ? [origin.Id] : [origin.Id, validation.Id]);
        PathStep[] steps = validation == null ? [Step("source", origin), Step("sink", sink)] :
            [Step("source", origin), Step(protectedExtent ? "protection" : "ineffective_protection", validation), Step("sink", sink)];
        Paths.Add(new(FlowId(origin, sink, protectedExtent ? "Protected" : "Unknown", steps), origin.Id, sink.Id, sink.Capability,
            AllocationExtentCwes, protectedExtent ? "protected" : "unknown", steps,
            protectedExtent ? null : ["macro_expansion_and_target_size_width_require_confirmation"],
            new("mehscan c-family allocation-size relationship 1", 1), protectedExtent ? [validation!.Id] : null));
    }
}
