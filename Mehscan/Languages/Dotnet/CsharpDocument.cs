using AstGrep;
using System.Text;

namespace Mehscan;

internal sealed partial class CsharpDocument(SourceFile file, SourceText source, SyntaxTree tree)
{
    public SourceFile File => file;
    public SourceText Snapshot => source;
    public bool HasSyntaxErrors => tree[0].HasError;

    public void FilterInvalidSyntax()
    {
        if (!HasSyntaxErrors || Evidence.Count == 0) return;
        List<(int Start, int End)> errors = [];
        for (int n = 0; n < tree.Count; n++)
            if (tree[n].Kind == ushort.MaxValue || tree[n].Missing) errors.Add((tree[n].Start, tree[n].End));
        Evidence.RemoveAll(e => errors.Exists(r => r.Start < e.Location.End.ByteOffset &&
            (r.Start == r.End ? e.Location.Start.ByteOffset <= r.Start : e.Location.Start.ByteOffset < r.End)));
        var ids = Evidence.Select(e => e.Id).ToHashSet(StringComparer.Ordinal);
        requestValues.RemoveAll(v => !ids.Contains(v.Item.Id));
        redirectControls.RemoveAll(v => !ids.Contains(v.Item.Id));
        pathChecks.RemoveAll(v => !ids.Contains(v.Item.Id));
        requestTargets.RemoveAll(v => !ids.Contains(v.Sink.Id));
        Paths.RemoveAll(p => p.Steps.Any(s => s.EvidenceId != null && !ids.Contains(s.EvidenceId)));
    }

    public readonly List<DotnetEvidence> Evidence = [];
    private readonly List<int> methods = [], invocations = [], creations = [], contracts = [];
    private readonly HashSet<string> declaredTypes = new(StringComparer.Ordinal);
    private readonly HashSet<string> usings = new(StringComparer.Ordinal);
    private Dictionary<string, List<int>>? receiverDeclarations;
    private ConditionalAvailability? regions;
    private static readonly Reachability Reachable = new("reachable");

    public void Index()
    {
        for (int n = 0; n < tree.Count; n++)
        {
            switch (Kind(n))
            {
                case "method_declaration": methods.Add(n); break;
                case "object_creation_expression": creations.Add(n); break;
                case "invocation_expression": invocations.Add(n); break;
                case "record_declaration": case "class_declaration": case "struct_declaration":
                    declaredTypes.Add(Name(n));
                    break;
                case "interface_declaration":
                    if (Attributes(n).Contains("ServiceContract")) contracts.Add(n);
                    break;
                case "using_directive": usings.Add(Compact(Text(n))); break;
            }
        }
    }

    private string Kind(int n) => n < 0 ? "" : tree.KindName(n);
    private string Text(int n) => n < 0 ? "" : Encoding.UTF8.GetString(tree.Text(n));
    private string Name(int n) => Text(tree.Field(n, "name"));
    private static string Compact(string s) => string.Concat(s.Where(c => !char.IsWhiteSpace(c)));
    private static string TypeName(string s)
    {
        string t = Compact(s).TrimEnd('?');
        return t.StartsWith("global::", StringComparison.Ordinal) ? t[8..] : t;
    }
    private static string Terminal(string s) => s[(s.LastIndexOf('.') + 1)..];
    private IEnumerable<int> Children(int n, string kind) => tree.Children(n).Where(i => Kind(i) == kind);
    private IEnumerable<int> Named(int n) => tree.Children(n).Where(i => tree[i].Named);
    private IEnumerable<int> Parameters(int n) => Children(tree.Field(n, "parameters"), "parameter");
    private bool Modifier(int n, string word) => Children(n, "modifier").Any(i => Text(i).Trim() == word);
    private bool Imports(string ns) => usings.Contains($"using{ns};") || usings.Contains($"globalusing{ns};");
    private int FindAncestor(int node, string kind) => tree.Ancestors(node).FirstOrDefault(i => Kind(i) == kind, -1);
    private IEnumerable<int> Bases(int n) => Named(Children(n, "base_list").FirstOrDefault(-1));
    private string ParameterType(int n) => TypeName(Text(tree.Field(n, "type")));
    private IEnumerable<string> Attributes(int n)
    {
        foreach (int list in Children(n, "attribute_list"))
            foreach (int attribute in Children(list, "attribute"))
            {
                string name = Name(attribute);
                name = name[(name.LastIndexOfAny(['.', ':']) + 1)..];
                yield return name.EndsWith("Attribute", StringComparison.Ordinal) ? name[..^9] : name;
            }
    }

    private SourceMatch Capture(int n) => source.Match(tree[n].Start, tree[n].End, false);

    private int EnclosingMethod(int node) => tree.Ancestors(node).FirstOrDefault(n =>
        Kind(n) is "method_declaration" or "constructor_declaration" or "local_function_statement", -1);

    private IEnumerable<int> ReceiverDeclarations(string name)
    {
        if (receiverDeclarations == null)
        {
            receiverDeclarations = new(StringComparer.Ordinal);
            for (int n = 0; n < tree.Count; n++)
            {
                if (Kind(n) is not ("parameter" or "variable_declarator")) continue;
                string declared = Name(n);
                if (!receiverDeclarations.TryGetValue(declared, out var nodes)) receiverDeclarations.Add(declared, nodes = []);
                nodes.Add(n);
            }
        }
        return receiverDeclarations.TryGetValue(name, out var found) ? found : [];
    }

    private void AddParameter(int parameter, string rule, string symbol, string binding, bool rpc)
    {
        int name = Kind(parameter) == "implicit_parameter" ? parameter : tree.Field(parameter, "name");
        if (name < 0) return;
        var captured = Capture(name);
        Dictionary<string, SourceMatch> captures = new() { ["parameter"] = captured };
        int type = tree.Field(parameter, "type");
        if (type >= 0) captures.Add("type", Capture(type));
        regions ??= new(source.Bytes);
        string id = EvidenceId.For(file.Relative, rule, tree[name].Start, tree[name].End);
        var item = new DotnetEvidence(id, rule, "source", rpc ? "rpc_request_data" : "http_request_data", captured.Location, symbol,
            captures, ["CWE-20"], rpc ? ["rpc", "remote", "attacker-controlled", binding, "parameter-binding"] :
                ["http", "request", "attacker-controlled", "aspnet-core", "model-binding", binding],
            "medium", new("ast", rpc ? "mehscan csharp-rpc-parameter-summary 1" : "mehscan csharp-aspnet-parameter-summary 1", 1),
            new(false, Reachable, regions.At(tree[parameter].Start, tree[parameter].End)));
        Evidence.Add(item);
        int scope = FlowScope(parameter);
        if (!inputParameters.TryGetValue(scope, out var parameters)) inputParameters.Add(scope, parameters = []);
        parameters.Add(item);
    }

    private DotnetEvidence AddObservation(int node, int operand, string rule, string kind, string capability, string role,
        string[] cwes, string[] tags, string engine = LegacyEngine, string confidence = "high", string[]? related = null, int version = 1, bool includeLiteral = true, ResourcePolicy? policy = null, OperandFact[]? facts = null, bool linkInput = true)
    {
        int owner = EnclosingMethod(node);
        var item = new DotnetEvidence(EvidenceId.For(file.Relative, rule, tree[node].Start, tree[node].End), rule, kind, capability,
            source.Locate(tree[node].Start, tree[node].End), owner < 0 ? null : Name(owner), new() { [role] = Capture(operand) },
            cwes, tags, confidence, new("ast", engine, version), new(false, Reach(node),
                (regions ??= new(source.Bytes)).At(tree[node].Start, tree[node].End), includeLiteral ? new() { [role] = Literal(operand) } : null, facts, policy), related);
        Evidence.Add(item);
        if (kind == "source" && Usable(item)) requestValues.Add((node, item));
        if (linkInput && kind == "sink" && rule is not (CookieIssue or PrivilegeSink) && Usable(item)) LinkInputParameters(operand, item);
        return item;
    }

    private void AddLiteralCapture(DotnetEvidence item, string role, int node)
    {
        item.Captures!.Add(role, Capture(node));
        item.Context.Literals!.Add(role, Literal(node));
    }

    private IEnumerable<int> ArgumentValues(int call) =>
        Named(tree.Field(call, "arguments")).Select(n => Kind(n) == "argument" ? Named(n).LastOrDefault(n) : n);
}
