using System.Globalization;

namespace Mehscan;

internal sealed record RubyOperandFact(string Role, string Kind, Location Location, string Value, string[] RemainingChecks);
internal sealed record RubyContext(bool Comment, Reachability Reachability, Availability Availability, RubyOperandFact[]? OperandFacts = null);
internal sealed record RubyEvidence(string Id, string RuleId, string Kind, string Capability, Location Location,
    string? EnclosingSymbol, Dictionary<string, SourceMatch> Captures, string[]? CweCandidates, string[] Tags,
    string Confidence, EvidenceProvenance Provenance, RubyContext Context) : EvidenceItem;

internal sealed partial class RubyOperations
{
    private static readonly RubyContext UnknownContext = new(false, new("unknown"), new("unknown"));
    private static readonly PathProvenance DirectProvenance = new("tree-sitter Ruby direct operand 1", 0);

    private enum CallFamily { Other, Open3Capture, Record, Controller, Library }

    private static CallFamily Family(string method) => method switch
    {
        "capture2" or "capture2e" or "capture3" => CallFamily.Open3Capture,
        "where" or "sql" or "find_by" or "find_by!" or "find_by_sql" or "order" or "reorder" or "having"
            or "joins" or "from" or "select" or "group" => CallFamily.Record,
        "render" or "redirect_to" or "send_file" => CallFamily.Controller,
        "load" or "restore" or "unsafe_load" or "get" or "get_response" or "post" or "read" or "binread"
            or "write" or "binwrite" or "exec" or "spawn" or "system" => CallFamily.Library,
        _ => CallFamily.Other
    };

    public void Collect(List<RubyEvidence> evidence, List<DirectPath> paths)
    {
        IndexLoads();
        var sources = new Dictionary<int, RubyEvidence>();
        for (int n = 0; n < syntax.Tree.Count; n++)
        {
            if (Kind(n) != "call") continue;
            string method = FieldText(n, "method");
            var family = Family(method);
            if (family == CallFamily.Other) continue;
            int receiver = Field(n, "receiver");
            int[] args = syntax.Arguments(n);
            if (args.Length == 0) continue;
            if (family == CallFamily.Open3Capture)
            {
                if (Open3Call(n, receiver, args))
                    evidence.Add(Observation(n, Open3, new()
                    {
                        ["command"] = syntax.Capture(args[0]), ["receiver"] = syntax.Capture(receiver),
                        ["library_load"] = syntax.Capture(Load("open3", n))
                    }, true));
                continue;
            }
            if (Field(n, "block") >= 0) continue;
            string? owner = syntax.Owner(n);
            int scope = MethodScope(n);
            Operation? op = family switch
            {
                CallFamily.Record => RecordOperation(receiver, method, args[0], owner),
                CallFamily.Controller when Kind(scope) == "method" => ControllerOperation(receiver, method, args, owner),
                CallFamily.Library => LibraryOperation(n, receiver, method, args, owner),
                _ => null
            };
            if (op == null || Fixed(op.Operand)) continue;
            int[] operands = RequestOperands(op.Operand);
            var witness = operands.Length > 0 && Kind(scope) == "method" && !ShadowsParams(scope)
                ? project.Witness(owner, true, "params") : null;
            int policy = op.Rule == Redirect ? RedirectPolicy(args) : -1;
            if (witness == null && policy < 0 && op.Rule.Capability is "filesystem_read" or "filesystem_write" or "redirect"
                && !syntax.Interpolated(op.Operand)) continue;
            var captures = new Dictionary<string, SourceMatch> { [op.Rule.Role] = syntax.Capture(op.Operand) };
            if (op.Binding != null) captures.Add("api_binding", op.Binding);
            if (policy >= 0) captures.Add("redirect_policy", syntax.Capture(policy));
            var sink = Observation(n, op.Rule, captures, witness != null || policy >= 0 || op.Rule == Kernel);
            evidence.Add(sink);
            if (witness == null) continue;
            foreach (int parameter in operands)
            {
                if (!sources.TryGetValue(parameter, out var source))
                {
                    source = Observation(parameter, Request, new() { ["field"] = syntax.Capture(parameter), ["api_binding"] = witness }, false);
                    sources.Add(parameter, source);
                    evidence.Add(source);
                }
                paths.Add(Link(source, sink));
            }
        }
        evidence.Sort((a, b) => a.Location.Start.ByteOffset != b.Location.Start.ByteOffset
            ? a.Location.Start.ByteOffset.CompareTo(b.Location.Start.ByteOffset) : string.CompareOrdinal(a.RuleId, b.RuleId));
    }

    private bool Fixed(int n) => Kind(n) is "integer" or "float" or "nil" or "true" or "false" or "simple_symbol" ||
        Kind(n) == "string" && !syntax.Interpolated(n);

    private int RedirectPolicy(int[] args)
    {
        int option = -1;
        foreach (int arg in args)
        {
            if (Opaque(arg)) return -1;
            if (Keyword(arg) != "allow_other_host" || Field(arg, "value") < 0) continue;
            if (option >= 0) return -1;
            option = arg;
        }
        return Kind(Field(option, "value")) == "true" ? option : -1;
    }

    private bool ShadowsParams(int method)
    {
        if (shadowedParams.TryGetValue(method, out bool shadows)) return shadows;
        for (int i = method; i < syntax.Tree[method].Next; i++)
        {
            int binding = Kind(i) switch
            {
                "method_parameters" or "block_parameters" => i,
                "assignment" or "operator_assignment" => Field(i, "left"),
                _ => -1
            };
            if (binding >= 0 && syntax.ContainsName(binding, "identifier", "params"))
                return shadowedParams[method] = true;
        }
        return shadowedParams[method] = false;
    }

    private bool Params(int n) => Kind(n) == "identifier" && syntax.Text(n) == "params" ||
        Kind(n) == "call" && Kind(Field(n, "receiver")) is "" or "self" && FieldText(n, "method") == "params" &&
        syntax.Arguments(n).Length == 0;

    private bool FixedKey(int n) => Kind(n) is "simple_symbol" or "string" && !syntax.Interpolated(n);

    private bool RequestParameter(int n)
    {
        if (Kind(n) == "element_reference")
        {
            int receiver = Field(n, "object");
            if (!Params(receiver)) return false;
            return syntax.Children(n).Where(i => i != receiver).ToArray() is [var key] && FixedKey(key);
        }
        return Kind(n) == "call" && Params(Field(n, "receiver")) && FieldText(n, "method") is "require" or "fetch" &&
            syntax.Arguments(n) is [var arg] && FixedKey(arg);
    }

    private int[] RequestOperands(int n)
    {
        if (RequestParameter(n)) return [n];
        if (Kind(n) == "string")
            return syntax.Children(n).Where(i => Kind(i) == "interpolation").SelectMany(syntax.Children).Where(RequestParameter).ToArray();
        if (Kind(n) == "call" && !project.Defines("URI") && syntax.Constant(Field(n, "receiver")) == "::URI" &&
            FieldText(n, "method") == "parse" && syntax.Arguments(n) is [var arg] && RequestParameter(arg)) return [arg];
        return [];
    }

    private RubyEvidence Observation(int n, RubyRule rule, Dictionary<string, SourceMatch> captures, bool direct)
    {
        var location = syntax.Location(n);
        string id = EvidenceId.For(location.Path, rule.Id, location.Start.ByteOffset, location.End.ByteOffset);
        bool open3 = rule == Open3;
        List<string> tags = open3 ? ["process", "review-origin:decision-critical", "review-language:ruby"] : ["review-language:ruby"];
        if (direct && !open3) tags.Add("review-origin:decision-critical");
        if (rule == RecordQuery || rule == ArelQuery) AnnotateQuery(captures, tags);
        if (!direct && (rule == Http || rule == Redirect || rule == Template) && !Quoted(captures[rule.Role].Text))
            tags.Add("review-origin:decision-critical");
        var context = UnknownContext;
        if (rule.Capability == "process_execution")
        {
            tags.Add("process-invocation:unresolved-shell");
            context = context with { OperandFacts = [new("command", "process_shell_mode", captures["command"].Location,
                "unresolved", ["caller_authority", "shell_selection_and_child_argument_semantics"])] };
        }
        if (rule.Capability == "deserialization") tags.Add("loader-capability:structured-data");
        int method = syntax.Ancestors(n).FirstOrDefault(i => Kind(i) is "method" or "singleton_method", -1);
        return new(id, rule.Id, rule == Request ? "source" : "sink", rule.Capability, location,
            method < 0 ? null : FieldText(method, "name"), captures, rule.Cwe == null ? null : [rule.Cwe],
            tags.ToArray(), "medium", new("ast", open3 ? "tree-sitter Ruby Open3 command string" : "tree-sitter Ruby operation binding", 1), context);
    }

    private static DirectPath Link(RubyEvidence source, RubyEvidence sink)
    {
        var s = source.Location;
        var t = sink.Location;
        string key = string.Create(CultureInfo.InvariantCulture,
            $"{source.Id}\0{sink.Id}\0Direct\0Source\0{s.Start.ByteOffset}\0{s.End.ByteOffset}\0Sink\0{t.Start.ByteOffset}\0{t.End.ByteOffset}");
        return new(EvidenceId.Hash("path-", key), source.Id, sink.Id, sink.Capability, sink.CweCandidates!, "direct",
            [new("source", s, source.Id), new("sink", t, sink.Id)],
            ["rails_parameter_binding_is_syntactic", "runtime_dispatch_unverified"], DirectProvenance);
    }
}
