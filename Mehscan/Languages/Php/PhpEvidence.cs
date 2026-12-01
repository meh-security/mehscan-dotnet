namespace Mehscan;

internal sealed record PhpEvidence(string Id, string RuleId, string Kind, string Capability, Location Location,
    string? EnclosingSymbol, Dictionary<string, SourceMatch> Captures, string[] CweCandidates, string[] Tags, string Confidence,
    EvidenceProvenance Provenance, PhpEvidenceContext Context, ResolvedSymbol? SymbolResolution) : EvidenceItem;

internal sealed record PhpEvidenceContext(bool Comment, Reachability Reachability, Availability Availability,
    Dictionary<string, LiteralFact> Literals, OperandFact[]? OperandFacts, PhpHttpRoute[]? HttpRoutes);

internal sealed partial class PhpDocument
{
    private static readonly LiteralFact UnknownLiteral = new("unknown");
    private static readonly Reachability UnknownReachability = new("unknown");
    private static readonly Availability UnknownAvailability = new("unknown");
    internal const string RelationshipResearch = "php-relationship-research";
    internal const string EncodingContextResearch = "php-encoding-context-research";
    internal const string FixedInclude = "php-fixed-code-relative-include";

    private readonly List<PhpEvidence> evidence = [];
    private readonly List<DirectPath> paths = [];
    private readonly Dictionary<int, PhpEvidence> inputs = [];
    private readonly HashSet<string> evidenceIds = new(StringComparer.Ordinal);
    private readonly HashSet<string> pathIds = new(StringComparer.Ordinal);
    private IReadOnlyDictionary<string, RuleDefinition> definitions = null!;

    internal IEnumerable<PhpEvidence> InputEvidence => inputs.Values;

    internal void CollectInputs(IReadOnlyDictionary<string, RuleDefinition> rules)
    {
        definitions = rules;
        for (int node = 1; node < tree.Count; node++)
            if ((RequestRule(node, out int field) ?? FrameworkInput(node, out field)) is {} id &&
                Emit(id, node, new() { ["field"] = field }, tags:
                    id == "php-http-request-data" && Kind(node) == "member_call_expression" && FieldText(node, "name") is "validated" or "safe" ?
                    [ValidatedRequestInput] : null) is {} observation)
                inputs[node] = observation;
    }

    internal (List<PhpEvidence> Evidence, List<DirectPath> Paths) Collect()
    {
        for (int node = 1; node < tree.Count; node++)
        {
            switch (Kind(node))
            {
                case "function_call_expression":
                    CollectFunction(node);
                    break;
                case "member_call_expression" or "nullsafe_member_call_expression" or "scoped_call_expression" or "object_creation_expression":
                    CollectDatabase(node);
                    CollectModel(node);
                    break;
                case "echo_statement" or "print_intrinsic":
                    CollectOutput(node);
                    break;
                case "expression_statement" when outputTags.ContainsKey(node):
                    CollectOutput(node, shortEcho: true);
                    break;
                case "shell_command_expression":
                    Emit("php-shell-command-operator", node, new() { ["command"] = node });
                    break;
                case "include_expression" or "include_once_expression" or "require_expression" or "require_once_expression":
                    int path = Children(node).FirstOrDefault(-1);
                    string? target = IncludeTarget(path);
                    bool exists = target != null && project.File(target) != null && !target.Split('/').Any(segment => segment is "uploads" or "cache" or "storage" or "generated");
                    Emit("php-file-inclusion", node, new() { ["path"] = path }, tags: exists ? [FixedInclude] : null,
                        fixedRole: target == null ? null : ("path", target));
                    break;
            }
        }
        CollectRouteEntries();
        evidence.Sort(static (left, right) => left.Location.Start.ByteOffset != right.Location.Start.ByteOffset
            ? left.Location.Start.ByteOffset.CompareTo(right.Location.Start.ByteOffset) : StringComparer.Ordinal.Compare(left.RuleId, right.RuleId));
        return (evidence, paths);
    }

    private PhpEvidence? Emit(string id, int node, Dictionary<string, int> operands, string? canonical = null, string[]? tags = null,
        OperandFact[]? facts = null, (string Role, string Value)? fixedRole = null, int routeOwner = -1)
    {
        if (!Valid(node) || operands.Values.Any(operand => operand < 0)) return null;
        var rule = definitions[id];
        var at = Locate(node);
        string evId = EvidenceId.For(at.Path, id, at.Start.ByteOffset, at.End.ByteOffset);
        if (!evidenceIds.Add(evId)) return null;
        var captures = operands.ToDictionary(pair => pair.Key, pair => Capture(pair.Value), StringComparer.Ordinal);
        var literals = operands.ToDictionary(pair => pair.Key, pair => Literal(pair.Value), StringComparer.Ordinal);
        if (fixedRole is {} fixedOperand) literals[fixedOperand.Role] = new("known", new StringLiteral(fixedOperand.Value));
        string? configKey = id switch
        {
            "php-url-stream-read" => "allow_url_fopen",
            "php-file-inclusion" when fixedRole == null => "allow_url_include",
            "php-upload-move" => "file_uploads",
            _ => null
        };
        if (configKey != null && project.Configuration.GetValueOrDefault(configKey) is {} declarations)
            facts = [.. facts ?? [], .. declarations];
        int owner = routeOwner >= 0 ? routeOwner : Scope(node);
        if (owner != 0 && rule.Kind == "sink")
        {
            string? role = rule.Capability switch
            {
                "database_query" => "query_operation",
                "filesystem_read" or "filesystem_write" or "resource_access" => "resource_operation",
                "outbound_network_request" => "outbound_operation",
                _ => null
            };
            if (role != null) facts = [.. facts ?? [], new(role, "query_structure", Locate(owner), "local_callable_context", [])];
        }
        var row = new PhpEvidence(evId, id, rule.Kind, rule.Capability, at, owner == 0 ? null : FieldText(owner, "name"),
            captures, rule.Cwe, tags == null ? rule.Tags : [.. rule.Tags, .. tags], rule.Confidence,
            new("ast", "mehscan PHP API binding 1", rule.Version), new(false, UnknownReachability, UnknownAvailability, literals, facts,
                EffectiveRoutes(owner) is {} bindings ? [.. bindings.Select(binding => binding.Route)] : null),
            canonical == null ? null : Symbol(canonical, node));
        evidence.Add(row);
        if (rule.Kind == "sink" && (inputs.Count != 0 || EffectiveRoutes(owner) != null || bladeRenders.Count != 0) && fixedRole == null) Link(row, operands);
        return row;
    }

    private ResolvedSymbol Symbol(string canonical, int node)
    {
        string observed = Kind(node) == "object_creation_expression"
            ? Text(Children(node).FirstOrDefault(n => Kind(n) != "arguments", -1))
            : FieldText(node, Kind(node) == "function_call_expression" ? "function" : "name");
        string method = observed.StartsWith('\\') ? "fully_qualified" :
            Kind(node) == "function_call_expression" && !observed.Equals(canonical, StringComparison.OrdinalIgnoreCase) ? "alias" : "unqualified";
        return new(canonical, observed, method, "high");
    }

    private void Link(PhpEvidence sink, Dictionary<string, int> operands)
    {
        foreach (var relation in RuleCatalog.Relations.Value[sink.Capability])
        foreach (string role in relation.Inputs)
        {
            if (!operands.TryGetValue(role, out int operand)) continue;
            if (sink.Tags.Contains("process-invocation:direct-api") && role == "arguments") continue;
            int budget = 72;
            foreach (var (origin, trace) in Origins(operand, operand, 10, ref budget))
            {
                if (!relation.Sources.Contains(origin.Capability)) continue;
                string id = EvidenceId.Hash("path-", origin.Id + "\\0" + sink.Id + "\\0" + string.Join(',', relation.Cwes));
                if (!pathIds.Add(id)) continue;
                bool encoded = sink.Tags.Contains(EncodingContextResearch);
                paths.Add(new(id, origin.Id, sink.Id, sink.Capability, relation.Cwes, encoded ? "unknown" : trace.Length == 0 ? "direct" : "propagated",
                    [new("source", origin.Location, origin.Id), ..trace, new("sink", sink.Location, sink.Id)],
                    encoded ? ["Verify encoding arguments and the final HTML or script context."] : null,
                    new("mehscan PHP bounded operands 1", trace.Length)));
            }
        }
    }

    private IReadOnlyList<(PhpEvidence Source, PathStep[] Trace)> Origins(int node, int at, int depth, ref int budget)
    {
        if (node < 0 || depth == 0 || --budget < 0) return [];
        node = Unwrap(node);
        if (node == at && inputs.TryGetValue(node, out var direct)) return [(direct, [])];
        if (node < 0) return [];
        List<(PhpEvidence Source, PathStep[] Trace)>? results = null;
        if (Kind(node) == "variable_name" && LastWrite(node, at) is (>= 0 and var write, true) &&
            Kind(write) == "augmented_assignment_expression" && FieldText(write, "operator") == ".=" &&
            Kind(Field(write, "left")) == "variable_name" && MandatoryBefore(write, at) &&
            !IncludesBetween(write, at).Any() && !PassedBetween(Text(node), write, at))
        {
            int right = Field(write, "right");
            foreach (var (origin, trace) in Origins(node, write, depth - 1, ref budget).Concat(Origins(right, right, depth - 1, ref budget)))
                (results ??= []).Add((origin, [.. trace, new("assignment", Locate(write), null, Text(node))]));
        }
        foreach (int part in OperandInputs(node, at))
        foreach (var (origin, trace) in Origins(part, part, depth - 1, ref budget))
            (results ??= []).Add((origin, [.. trace, new(Kind(node) == "variable_name" ? "assignment" : "alias", Locate(node), null,
                Kind(node) == "variable_name" ? Text(node) : "operand composition")]));
        foreach (var (edge, location, step) in ForwardedValue(node, at))
        foreach (var (origin, trace) in edge.Document.Origins(edge.Node, location, depth - 1, ref budget))
            (results ??= []).Add((origin, [.. trace, step]));
        return results ?? (IReadOnlyList<(PhpEvidence, PathStep[])>)[];
    }

    private IEnumerable<int> OperandInputs(int node, int at) => Kind(node) switch
    {
        "variable_name" when ValueAt(node, at, checkCalls: true) is >= 0 and var value => [value],
        "binary_expression" when IsConcat(node) => [Field(node, "left"), Field(node, "right")],
        "conditional_expression" => [Field(node, "body"), Field(node, "alternative")],
        "encapsed_string" or "shell_command_expression" or "heredoc" or "array_creation_expression" => Children(node).Take(16),
        "array_element_initializer" => Children(node).TakeLast(1),
        "subscript_expression" => Children(node).Take(1),
        "binary_expression" when FieldText(node, "operator") == "??" => [Field(node, "left"), Field(node, "right")],
        "function_call_expression" when Resolve(Field(node, "function"), true) is "realpath" or "htmlspecialchars" or "htmlentities" or "escapeshellarg" =>
            Arguments(node)?.Take(1) ?? [],
        "object_creation_expression" when Resolve(Children(node).FirstOrDefault(n => Kind(n) != "arguments", -1), false) == "mongodb\\driver\\query" =>
            Arguments(node)?.Take(1) ?? [],
        _ => []
    };

    private bool EncodedOutput(int operand)
    {
        int expression = StableValue(operand);
        return Kind(expression) == "function_call_expression" && Resolve(Field(expression, "function"), true) is "htmlspecialchars" or "htmlentities";
    }
}
