namespace Mehscan;

internal sealed partial class NativeDocument
{
    private const string StreamReadEngine = "tree-sitter native stream reads";
    private const string DescriptorAdapterRule = "native-stream-descriptor-adapter";
    private static readonly string[] StreamInputCwes = ["CWE-20"];
    private readonly record struct StreamRead(string Api, int Stream, int Value, int Size, int ElementSize, string Result, bool Member = false);
    private Dictionary<int, CallEvidence>? streamCounts;
    private string NativeInputRule => tree.Language == AstGrep.Language.C ? "c-native-external-input" : "cpp-native-external-input";

    private void CollectNativeStreamInputs()
    {
        bool cpp = tree.Language == AstGrep.Language.Cpp;
        bool adapters = HasText("fdopen"u8);
        if (!HasText("fread"u8) && !HasText("fgets"u8) && !HasText("getline"u8) && !HasText("getdelim"u8) &&
            !adapters && !(cpp && HasText("read"u8) && (HasText("stream"u8) || HasText("cin"u8)))) return;

        foreach (var (_, sites) in Scopes())
        {
            if (adapters)
            {
                foreach (var call in sites.Calls)
                    if (call.Args.Length == 2 && UnqualifiedCallName(call) == "fdopen" && CStreamApi(call, "fdopen", inStd: false))
                        ObserveDescriptorAdapter(sites, call);
            }
            for (int i = 0; i < sites.Calls.Count; i++)
            {
                Call call = sites.Calls[i];
                string name = UnqualifiedCallName(call);
                if (ReadStream(call, name, cpp) is {} read)
                    ObserveStreamRead(sites, i, read);
                else if (cpp && call.Name.EndsWith("gcount", StringComparison.Ordinal))
                    LinkStreamCount(sites, i);
            }
        }
    }

    private StreamRead? ReadStream(Call call, string name, bool cpp)
    {
        int arity = call.Args.Length;
        switch (name)
        {
            case "fread" when arity == 4 && CStreamApi(call, name, inStd: true):
                return new(name, call.Arg(3), call.Arg(0), call.Arg(2), call.Arg(1), "element_count");
            case "fgets" when arity == 3 && CStreamApi(call, name, inStd: true):
                return new(name, call.Arg(2), call.Arg(0), call.Arg(1), -1, "destination_pointer_or_null");
            case "getline" or "getdelim" when arity == (name == "getline" ? 3 : 4) && CStreamApi(call, name, inStd: false):
                int output = Unwrap(call.Arg(0));
                int value = Is(Field(output, "operator"), "&"u8) ? Unwrap(Field(output, "argument")) : -1;
                return new(name, call.Arg(arity - 1), value, call.Arg(1), -1, "byte_count_or_minus_one");
            case "getline" when cpp && arity is 2 or 3 && Names.StandardApi(call.Callee, name) && CppInputStream(call.Arg(0)):
                return new("std::getline", call.Arg(0), call.Arg(1), -1, -1, "stream_state");
        }

        if (!cpp || arity is < 2 or > 3 || !(call.Name.EndsWith("read", StringComparison.Ordinal) || call.Name.EndsWith("getline", StringComparison.Ordinal)) ||
            !Member(call, out int receiver, out string member) || member is not ("read" or "getline") || member == "read" && arity != 2 ||
            !CppInputStream(receiver) || Names.Macro(member, call.Callee)) return null;
        return new("std::istream::" + member, receiver, call.Arg(0), call.Arg(1), -1, "byte_count_via_gcount", Member: true);
    }

    private bool CppInputStream(int operand)
    {
        operand = Unwrap(operand);
        if (Names.StandardApi(operand, "cin")) return true;
        int binding = CppStreamBinding(operand);
        return binding >= 0 && WellFormed(binding) && Covers(binding, operand) &&
            Names.StandardStreamType(CppStreamType(binding)) is "ifstream" or "fstream" or "istream" or "iostream";
    }

    private void ObserveDescriptorAdapter(FunctionSites sites, Call call)
    {
        var origin = FindCOpen(sites, call.Arg(0), call.Node);
        string mode = StdioWriteMode(ResolveOptions(sites, call.Arg(1))) switch { true => "write", false => "read", _ => "unresolved" };
        Observe(call.Node, DescriptorAdapterRule, "resource", "resource_access", StreamInputCwes,
            ["native", "filesystem-mode:" + mode], StreamReadEngine, [("descriptor", call.Arg(0)), ("mode", call.Arg(1))],
            related: origin == null ? null : [origin.Id], canonical: "fdopen");
    }

    private void ObserveStreamRead(FunctionSites sites, int index, StreamRead read)
    {
        Call call = sites.Calls[index];
        bool cppStream = read.Member || read.Api == "std::getline";
        var origin = cppStream ? FindCppOpen(sites, index, read.Stream) : FindCOpen(sites, read.Stream, call.Node, stream: true);
        var related = origin == null ? null : (string[])[.. (origin.RelatedEvidence ?? []), origin.Id];
        int size = read.Result == "byte_count_or_minus_one" ? -1 : read.Size;
        (string Role, int Node)[] operands = [("stream", read.Stream), ("value", read.Value), ("size", size), ("element_size", read.ElementSize),
            ("capacity_pointer", size < 0 ? read.Size : -1)];
        OperandFact[] facts = [new("stream_read_result", "local_operand_origin", Locate(call.Node), read.Result, [])];
        int existing = AtSite(call.Node, NativeInputRule);
        if (existing < 0)
        {
            Observe(call.Node, NativeInputRule, "source", "external_input", StreamInputCwes, ["native", "stream-input"], StreamReadEngine,
                operands, related, confidence: "medium", operandFacts: facts, canonical: read.Api);
            return;
        }

        // Keep the catalog's fread observation and identity when enriching its operands.
        var item = Evidence[existing];
        foreach (var (role, node) in operands)
        {
            if (node < 0 || !item.Captures.TryAdd(role, Match(node))) continue;
            item.Literals.Add(role, Literals.Evaluate(node));
        }
        Evidence[existing] = item with { Callee = item.Callee with { Canonical = read.Api }, OperandFacts = facts, RelatedEvidence = related };
    }

    private void LinkStreamCount(FunctionSites sites, int index)
    {
        Call count = sites.Calls[index];
        if (count.Args.Length != 0 || !Member(count, out int receiver, out string name) || name != "gcount" ||
            !CppInputStream(receiver) || Names.Macro(name, count.Callee) || !Applicable(count.Node)) return;

        for (int i = index - 1; i >= 0; i--)
        {
            Call prior = sites.Calls[i];
            if (!TouchesStream(prior, receiver) || !Applicable(prior.Node) || OppositeBranches(prior.Node, count.Node)) continue;
            if (Member(prior, out _, out string member) && member is "gcount" or "good" or "eof" or "fail" or "bad") continue;
            if (AtSite(prior.Node, NativeInputRule) is >= 0 and var found &&
                Evidence[found].Callee.Canonical is "std::istream::read" or "std::istream::getline" &&
                Dominates(prior.Node, count.Node) && Covers(prior.Node, count.Node) && Unchanged(sites, receiver, prior.Node, count.Node))
                (streamCounts ??= [])[count.Node] = Evidence[found];
            break;
        }
    }
}
