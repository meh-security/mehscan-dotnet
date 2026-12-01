using AstGrep;

namespace Mehscan;

internal sealed record RustEvidence(string Id, string RuleId, string Kind, string Capability, Location Location, string? EnclosingSymbol,
    Dictionary<string, SourceMatch>? Captures, string[]? CweCandidates, string[] Tags, string Confidence, EvidenceProvenance Provenance,
    RustEvidenceContext Context, string[]? RelatedEvidence = null) : EvidenceItem;

internal sealed record RustEvidenceContext(bool Comment, Reachability Reachability, Availability Availability,
    Dictionary<string, LiteralFact>? Literals = null, OperandFact[]? OperandFacts = null,
    ConfigurationDependency[]? ConfigurationDependencies = null);

internal sealed partial class RustDocument
{
    internal const string FixedSqlProof = "fixed_rust_sql_text";
    internal const string HttpResearchTag = "rust-outbound:unresolved-endpoint";
    internal const string SqlResearchTag = "rust-query:unresolved-operand-origin";
    private const string AstGrepEngine = "ast-grep 0.45.1";
    private const string RustEngine = "mehscan rust-source-context 1";
    private const string ProcessRule = "rust-process-execution";
    private const string HttpRule = "rust-outbound-http";
    private sealed record Observation(int Node, RustEvidence Evidence, Dictionary<string, int> Operands);
    private readonly Dictionary<(string Rule, int Site), Observation> observations = [];
    private IReadOnlyDictionary<string, RuleDefinition> definitions = null!;
    internal List<RustEvidence> Evidence { get; } = [];
    internal List<DirectPath> Paths { get; } = [];
    internal IEnumerable<string> RuleIds => observations.Keys.Select(k => k.Rule);

    private static Dictionary<string, int> Operands(params ReadOnlySpan<(string Role, int Node)> items)
    {
        Dictionary<string, int> result = new(items.Length, StringComparer.Ordinal);
        foreach (var (role, node) in items)
            if (node >= 0) result.Add(role, node);
        return result;
    }

    private string? Enclosing(int node)
    {
        if (Kind(node) == "impl_item" && Field(node, "type") is >= 0 and var type) return Text(type);
        int function = Kind(node) == "function_item" ? node : Ancestor(node, "function_item");
        return function < 0 ? null : Named(function, "name");
    }

    private void Catalog(int node, string id, Dictionary<string, int> operands, string? kind = null, string[]? tags = null,
        string[]? related = null, string? engine = null)
    {
        if (!definitions.TryGetValue(id, out var rule)) return;
        AddEvidence(node, id, kind ?? rule.Kind, rule.Capability, operands, rule.Cwe, tags ?? rule.Tags,
            rule.Confidence, engine ?? AstGrepEngine, rule.Version, related);
    }

    private void Synthetic(int node, string id, string kind, string capability, Dictionary<string, int> operands,
        string[] cwes, string[] tags, string confidence = "medium", string? engine = null) =>
        AddEvidence(node, id, kind, capability, operands, cwes, tags, confidence, engine ?? RustEngine, 1, null);

    private void AddEvidence(int node, string id, string kind, string capability, Dictionary<string, int> operands, string[] cwes,
        string[] tags, string confidence, string engine, int version, string[]? related, Dictionary<string, SourceMatch>? support = null)
    {
        if (!Admitted(node) || observations.ContainsKey((id, node))) return;
        var captures = operands.Count == 0 ? null : operands.ToDictionary(pair => pair.Key,
            pair => source.Match(tree[pair.Value].Start, tree[pair.Value].End));
        var literals = operands.Count == 0 ? null : operands.ToDictionary(pair => pair.Key, pair => Literal(pair.Value));
        List<OperandFact>? facts = null;
        if (kind == "sink" && capability == "database_query" && operands.TryGetValue("query", out int query))
        {
            if (literals!["query"].Value is StringLiteral)
            {
                var capture = captures!["query"];
                facts = [new("query", "query_structure", capture.Location, capture.Text, [FixedSqlProof])];
            }
            else
            {
                captures!["dynamic_operand"] = captures["query"];
                operands["dynamic_operand"] = query;
                tags = [..tags, SqlResearchTag];
                if (SqlProducer(query, 0) is >= 0 and var producer)
                    facts = [new("query", "semantic_definition", Location(producer), "local_query_initializer", ["query_producer_and_per_site_execution"])];
                else if (Kind(Unwrap(query)) == "call_expression" && CallDefinition(Site(Unwrap(query))) is {} helper)
                    facts = [new("query", "semantic_definition", helper.Document.Location(helper.Node), "local_query_producer", ["query_producer_and_per_site_execution"])];
            }
        }
        if (id == "rust-reqwest-request-dispatch" && !operands.ContainsKey("endpoint") && operands.TryGetValue("request", out int request))
        {
            tags = [..tags, HttpResearchTag];
            if (RequestFactory(request) is {} factory)
            {
                facts = [new("request", "semantic_definition", factory.Document.Location(factory.Node), "request_factory", ["endpoint_and_client_policy"])];
                captures!["request_factory_definition"] = factory.Document.Match(factory.Node);
            }
        }
        if (Path.EndsWith("/build.rs", StringComparison.Ordinal) || Path == "build.rs")
        {
            tags = [.. tags, "rust-build-script"];
            if (capability == "process_execution")
                (facts ??= []).Add(new("resource_execution_context", "operand_boundary", Location(node), "cargo_build_script", []));
        }
        if (support != null)
        {
            captures ??= new(StringComparer.Ordinal);
            foreach (var (role, capture) in support) captures.TryAdd(role, capture);
        }
        Location location = Location(node);
        var evidence = new RustEvidence(EvidenceId.For(Path, id, tree[node].Start, tree[node].End), id, kind, capability, location,
            Enclosing(node), captures, cwes.Length == 0 ? null : cwes, tags, confidence, new("ast", engine, version),
            new(false, Reachable(node), Available(node), literals, facts?.ToArray(), FileConfiguration?.Dependencies), related);
        observations.Add((id, node), new(node, evidence, operands));
    }

    private int SqlProducer(int query, int depth)
    {
        if (depth >= BindingDepth) return -1;
        int n = Unwrap(query);
        if (Kind(n) != "identifier" || Lookup(n, Text(n)) is not { Value: >= 0 } binding || !Stable(binding, n)) return -1;
        int origin = SqlProducer(binding.Value, depth + 1);
        return origin >= 0 ? origin : binding.Site;
    }

    private Reachability Reachable(int n)
    {
        for (int child = n, parent = Parent(child); parent >= 0; child = parent, parent = Parent(child))
        {
            if (Kind(parent) == "function_item") break;
            if (blockExits.TryGetValue(parent, out var exit) && child > exit.Site)
                return new("unreachable", exit.Reason);
            if (Kind(parent) != "if_expression") continue;
            var condition = Boolean(Unwrap(Field(parent, "condition")));
            if (condition == false && child == Field(parent, "consequence"))
                return new("unreachable", "condition_always_false");
            if (condition == true && child == Field(parent, "alternative"))
                return new("unreachable", "condition_always_true");
        }
        return new("reachable");
    }

    private void IndexBlockExit(int node)
    {
        int statement = Kind(Parent(node)) == "expression_statement" ? Parent(node) : node;
        int block = Parent(statement);
        if (Kind(block) != "block" || Available(statement).State != "always") return;
        string reason = Kind(node) switch
        {
            "return_expression" => "after_return",
            "break_expression" => "after_break",
            _ => "after_continue"
        };
        blockExits.TryAdd(block, (statement, reason));
    }

    private bool? Boolean(int n) => Kind(n) == "boolean_literal" ? Text(n) == "true" : null;

    private LiteralFact Literal(int n, int depth = 0)
    {
        if (depth >= BindingDepth) return new("unknown");
        n = Unwrap(n);
        string kind = Kind(n);
        if (String(n) is {} text) return new("known", new StringLiteral(text));
        if (Boolean(n) is bool truth) return new("known", new BooleanLiteral(truth));
        if (kind is "integer_literal" or "float_literal")
            return new("known", new NumberLiteral(Text(n).Replace("_", "", StringComparison.Ordinal)));
        if (kind == "identifier")
        {
            string name = Text(n);
            if (Lookup(n, name) is { Value: >= 0 } binding && Stable(binding, n) && !Children(binding.Site).Any(child => Kind(child) == "mutable_specifier") &&
                Literal(binding.Value, depth + 1) is { State: "known" } local)
                return local;
            return new("unknown", References: [name]);
        }
        if (kind == "array_expression")
        {
            var members = Children(n).Select(child => Literal(child, depth + 1).Value).ToArray();
            if (members.All(value => value != null) && !tree.Children(n).Any(child => Kind(child) == ";"))
                return new("known", new ArrayLiteral(members!));
        }
        if (kind == "call_expression")
        {
            var call = Site(n);
            if (call.Method is "as_str" or "to_owned" or "to_string" or "clone" && call.Arguments.Length == 0 && call.Receiver >= 0)
                return Literal(call.Receiver, depth + 1);
            if (CallPath(call) is "String::from" or "std::string::String::from" or "alloc::string::String::from" && call.Arguments.Length == 1)
                return Literal(call.Arg(0), depth + 1);
        }
        if (kind == "macro_invocation" && Macro(n) is "concat" or "format" or "include_str" && TryMacroString(n) is {} fixedValue)
            return new("known", new StringLiteral(fixedValue));
        return new("unknown");
    }

    private string? String(int n)
    {
        if (Kind(n) is not ("string_literal" or "raw_string_literal")) return null;
        string literal = Text(n);
        int open = literal.IndexOf('"'), close = literal.LastIndexOf('"');
        return open >= 0 && close > open ? literal[(open + 1)..close] : null;
    }

    private string Macro(int n) => Canonical(n, Named(n, "macro"));

    private string? TryMacroString(int n)
    {
        if (IsHidden(n, Macro(n), localValue: true)) return null;
        var parts = Children(Children(n).LastOrDefault(-1)).ToArray();
        if (parts.Length == 0 || String(parts[0]) is not {} first) return null;
        string macro = Macro(n);
        if (macro == "include_str" && parts.Length == 1)
        {
            // A literal include gives a fixed operand only if it is a discovered source input.
            return project.IncludedText(this, first);
        }
        if (macro == "concat" && parts.All(part => String(part) != null))
            return string.Concat(parts.Select(String));
        if (macro != "format") return null;
        var template = FixedFormat(first, parts.Skip(1).Select(String).ToArray());
        return template;
    }

    private static string? FixedFormat(string format, string?[] arguments)
    {
        if (arguments.Any(arg => arg == null)) return null;
        var result = new System.Text.StringBuilder(format.Length);
        int used = 0;
        for (int i = 0; i < format.Length; i++)
        {
            char c = format[i];
            if (c is not ('{' or '}')) { result.Append(c); continue; }
            if (++i >= format.Length) return null;
            if (format[i] == c) { result.Append(c); continue; }
            if (c != '{' || format[i] != '}' || used == arguments.Length) return null;
            result.Append(arguments[used++]);
        }
        return used == arguments.Length ? result.ToString() : null;
    }

    internal void Finish(ChangedRange[]? changed)
    {
        using (source.Profile?.Measure("security_paths")) CollectPaths();
        if (changed is { Length: > 0 })
            Paths.RemoveAll(p => !p.Steps.Any(step => step.Location.Path == Path && Scanner.Overlaps(changed, step.Location)));
        var keep = changed is { Length: > 0 } ? Paths.SelectMany(p => p.Steps).Select(s => s.EvidenceId).ToHashSet(StringComparer.Ordinal) : null;
        Evidence.AddRange(observations.Values.Select(o => o.Evidence)
            .Where(item => keep == null || Scanner.Overlaps(changed!, item.Location) || keep.Contains(item.Id))
            .OrderBy(item => item.Location.Start.ByteOffset).ThenBy(item => item.RuleId, StringComparer.Ordinal).ThenBy(item => item.Id, StringComparer.Ordinal));
    }
}
