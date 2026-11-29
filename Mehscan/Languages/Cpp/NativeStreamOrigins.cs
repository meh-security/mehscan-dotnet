namespace Mehscan;

internal sealed partial class NativeDocument
{
    private CallEvidence? FindCOpen(FunctionSites sites, int handle, int use, bool stream = false)
    {
        for (int depth = 0; depth <= FlowDepth; depth++)
        {
            handle = Unwrap(handle);
            if (Kind(handle) == "call_expression")
            {
                if (!Applicable(handle) || !Covers(handle, use) || !Dominates(handle, use)) return null;
                if (stream && AtSite(handle, DescriptorAdapterRule) is >= 0 and var adapter) return Evidence[adapter];
                Call call = Site(handle);
                string api = UnqualifiedCallName(call);
                bool valid = stream ? api is "fopen" or "freopen" : api is "open" or "openat";
                return valid && CStreamApi(call, api, inStd: stream) ? FileOpenAt(handle) : null;
            }
            if (Kind(handle) != "identifier" || Names.BindingDeclaration(handle, Text(handle)) < 0) return null;
            var (assignment, value) = AssignedValue(sites, handle);
            if (assignment < 0 || !Dominates(assignment, use) || !Covers(assignment, use) ||
                !StableStreamHandle(sites, handle, assignment, use)) return null;
            use = assignment;
            handle = value;
        }
        return null;
    }

    private CallEvidence? FindCppOpen(FunctionSites sites, int index, int receiver)
    {
        receiver = Unwrap(receiver);
        int binding = CppStreamBinding(receiver);
        if (binding < 0) return null;
        int use = sites.Calls[index].Node;
        for (int i = index - 1; i >= 0; i--)
        {
            Call prior = sites.Calls[i];
            if (prior.Node <= binding) break;
            if (!Applicable(prior.Node) || OppositeBranches(prior.Node, use) || !TouchesStream(prior, receiver) ||
                PreservesStreamOrigin(prior, receiver)) continue;
            return Member(prior, out int value, out string member) && member == "open" && SameLocal(value, receiver) &&
                Dominates(prior.Node, use) && Covers(prior.Node, use) && Unchanged(sites, receiver, prior.Node, use)
                    ? FileOpenAt(prior.Node) : null;
        }
        return Function(binding) == Function(use) && Applicable(binding) && Dominates(binding, use) && Covers(binding, use) && Unchanged(sites, receiver, binding, use)
            ? FileOpenAt(binding) : null;
    }

    private CallEvidence? FileOpenAt(int node)
    {
        string label = tree.Language == AstGrep.Language.C ? "c-" : "cpp-";
        int index = AtSite(node, label + "filesystem-write");
        if (index < 0) index = AtSite(node, label + "filesystem-read");
        return index < 0 ? null : Evidence[index];
    }

    private bool StableStreamHandle(FunctionSites sites, int handle, int from, int use)
    {
        if (!Unchanged(sites, handle, from, use)) return false;
        foreach (var call in sites.Calls)
        {
            if (call.Node <= from) continue;
            if (call.Node >= use) break;
            if (Applicable(call.Node) && !OppositeBranches(call.Node, use) && TouchesStream(call, handle) &&
                !PreservesStreamOrigin(call, handle)) return false;
        }
        return true;
    }

    private bool TouchesStream(Call call, int handle)
    {
        if (Member(call, out int receiver, out _) && SameStream(receiver, handle)) return true;
        foreach (int arg in call.Args)
        {
            int operand = Unwrap(arg);
            if (Is(Field(operand, "operator"), "&"u8)) operand = Field(operand, "argument");
            if (SameStream(operand, handle)) return true;
        }
        return false;
    }

    private bool SameStream(int first, int second) => SameLocal(first, second) ||
        Kind(first) == "qualified_identifier" && Kind(second) == "qualified_identifier" &&
        Names.StandardApi(first, "cin") && Names.StandardApi(second, "cin");

    private bool PreservesStreamOrigin(Call call, int handle)
    {
        if (Member(call, out int receiver, out string member) && SameStream(receiver, handle))
            return member is "read" or "getline" or "gcount" or "good" or "eof" or "fail" or "bad" or "is_open";
        var read = ReadStream(call, UnqualifiedCallName(call), tree.Language == AstGrep.Language.Cpp);
        return read is {} operation && SameStream(operation.Stream, handle);
    }
}
