using AstGrep;

namespace Mehscan;

internal sealed record KotlinEvidence(string Id, string RuleId, string Kind, string Capability, Location Location,
    string? EnclosingSymbol, Dictionary<string, SourceMatch> Captures, string[] CweCandidates, string[] Tags,
    string Confidence, EvidenceProvenance Provenance, KotlinEvidenceContext Context) : EvidenceItem;

internal sealed record KotlinEvidenceContext(bool Comment, Reachability Reachability, Availability Availability,
    Dictionary<string, LiteralFact>? Literals = null, OperandFact[]? OperandFacts = null);

internal sealed partial class KotlinDocument
{
    internal const string SpringSource = "kotlin-spring-mvc-parameter-source";
    internal const string FixedSqlProof = "kotlin_fixed_query_text";
    internal const string OperandResearch = "kotlin-query:unresolved-operand-origin";
    private sealed record Observation(int Node, KotlinEvidence Item, Dictionary<string, int> Operands);
    private readonly Dictionary<(int Node, string Rule), Observation> observations = [];
    private readonly Dictionary<int, KotlinEvidence> parameters = [];
    private bool parametersCollected;

    internal void CollectEvidence(PatternSet<RulePattern> catalog)
    {
        CollectParameters();
        CollectFilesystemOpens();
        foreach (var hit in Scanner.Matches(tree, source, catalog, true, null))
        {
            int site = hit.Node;
            var rule = hit.Rule.Definition;
            if (!Valid(site) || observations.ContainsKey((site, rule.Id))) continue;
            var operands = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var (role, variable) in hit.Rule.Captures)
                if (hit.Matcher.Capture(variable) is {} range && nodes.TryGetValue((range.Start, range.End), out int captured))
                    operands[role] = captured;
            NormalizeOperands(site, rule.Id, operands);
            inheritedMethods.Remove(site);
            bool accepted = rule.TypedCall is {} model ? AcceptTypedCall(site, model, operands) : Accept(site, rule.Id, operands);
            if (!accepted) continue;
            Add(site, rule, operands, "ast-grep 0.45.1");
        }
        EnrichPolicies();
    }

    internal (List<KotlinEvidence> Evidence, List<DirectPath> Paths) Finish(ILookup<StorageSlot, StoredWrite> writes, ChangedRange[]? changed)
    {
        storedWrites = writes;
        var paths = CollectPaths();
        var items = observations.Values.Select(o => o.Item);
        if (changed is { Length: > 0 })
        {
            paths.RemoveAll(path => !path.Steps.Any(step => step.Location.Path == Path && Scanner.Overlaps(changed, step.Location)));
            var endpoints = paths.SelectMany(path => path.Steps).Select(step => step.EvidenceId).ToHashSet();
            items = items.Where(e => endpoints.Contains(e.Id) || Scanner.Overlaps(changed, e.Location));
        }
        return (items.OrderBy(e => e.Location.Start.ByteOffset).ThenBy(e => e.Location.End.ByteOffset)
            .ThenBy(e => e.RuleId, StringComparer.Ordinal).ToList(), paths);
    }

    private KotlinEvidence Add(int node, RuleDefinition rule, Dictionary<string, int> operands, string engine, OperandFact? operationFact = null)
    {
        var tags = rule.Tags.ToList();
        var captures = operands.ToDictionary(o => o.Key, o => Capture(o.Value), StringComparer.Ordinal);
        var literals = operands.ToDictionary(k => k.Key, k => Literal(k.Value), StringComparer.Ordinal);
        List<OperandFact> facts = [];
        if (operationFact != null) facts.Add(operationFact);
        if (inheritedMethods.Remove(node, out var lineage))
            foreach (var declaration in lineage)
                facts.Add(new("kotlin_jvm_inherited_boundary", "query_structure", declaration, "Source-owned inherited SDK method",
                    ["The visible receiver type or all bound constructor choices inherit the SDK method through this declaration."]));
        string kind = rule.Kind;
        if (rule.Id == "kotlin-webclient-uri")
        {
            AddWebClientContext(node, captures, facts, tags);
            if (tags.Contains("outbound-request:unused-reactive-context")) kind = "resource";
        }
        if (rule.Kind == "sink" && rule.Capability == "process_execution")
        {
            tags.Add("process-invocation:executable-selection");
            if (literals.Values.Any(value => value.State != "known")) tags.AddRange(["review-origin:decision-critical", "review-language:kotlin"]);
        }
        if (rule.Kind == "sink" && rule.Capability == "database_query" && operands.TryGetValue("query", out int query))
        {
            AddQueryComposition(query, captures, facts, tags);
            if (FixedText(query))
                facts.Add(new("query", "query_structure", Locate(query), "fixed_query_text", [FixedSqlProof]));
            else if (!Origins(query, "query", 0).Any())
                tags.AddRange(["review-origin:decision-critical", "review-language:kotlin", OperandResearch]);
        }
        if (rule.Id == "kotlin-extended-nosql-query" && captures.TryGetValue("nosql_query", out var selector))
            captures["dynamic_operand"] = selector;
        var pos = Locate(node);
        int owner = tree.Ancestors(node).FirstOrDefault(n => Kind(n) == "function_declaration", -1);
        if (rule.Id.StartsWith("kotlin-ktor-", StringComparison.Ordinal) && ktorMounts.TryGetValue(owner, out var mount))
            facts.AddRange(mount);
        if (rule.Id == "kotlin-method-authorization") AddMethodSecurityFacts(node, facts);
        if (owner >= 0 && tree[owner].End - tree[owner].Start <= 4096 && rule.Capability is
            ("authentication" or "cookie_configuration" or "database_query" or "html_output" or "outbound_network_request" or "tls_configuration"))
            facts.Add(new("kotlin_callable", "query_structure", Locate(owner), "local_callable_context", []));
        if (rule.TypedCall?.AfterMatch == "jdbc_prepared_uses" && AddPreparedUses(node, facts) is >= 0 and var execution)
            captures["query_execution"] = Capture(execution);
        string name = Text(Child(owner, "simple_identifier"));
        var item = new KotlinEvidence(EvidenceId.For(Path, rule.Id, tree[node].Start, tree[node].End), rule.Id, kind, rule.Capability,
            pos, name.Length != 0 ? name : null, captures,
            rule.Cwe, [.. tags], rule.Confidence, new("ast", engine, rule.Version),
            new(false, Reach(node), new("always"), literals.Count == 0 ? null : literals, facts.Count == 0 ? null : [.. facts]));
        observations.Add((node, rule.Id), new(node, item, operands));
        return item;
    }

    private void CollectParameters()
    {
        if (parametersCollected) return;
        parametersCollected = true;
        var definition = new RuleDefinition(SpringSource, "source", "http_request_data", "high", 1,
            ["CWE-20"], ["kotlin", "spring-mvc", "request", "attacker-controlled"], []);
        for (int i = 1; i < tree.Count; i++)
        {
            if (Kind(i) != "function_declaration" || !HasAnnotation(i, Spring, "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping"))
                continue;
            int owner = tree.Ancestors(i).FirstOrDefault(IsClass, -1);
            if (!HasAnnotation(owner, Spring, "RestController") && !HasAnnotation(owner, "org.springframework.stereotype.", "Controller")) continue;
            int modifiers = -1;
            foreach (int parameter in Named(Child(i, "function_value_parameters")))
            {
                if (Kind(parameter) == "parameter_modifiers") { modifiers = parameter; continue; }
                bool bound = HasAnnotation(modifiers, Spring, "RequestParam", "PathVariable", "RequestHeader", "CookieValue", "RequestBody");
                modifiers = -1;
                int name = Child(parameter, "simple_identifier");
                if (bound && Valid(parameter) && name >= 0 && Exact(Text(Type(parameter)), "kotlin.String", parameter, type: true))
                    parameters[name] = Add(parameter, definition, new() { ["parameter"] = name }, "mehscan Kotlin MVC scalar summary 1");
            }
        }
    }

    private Reachability Reach(int n)
    {
        foreach (int parent in tree.Ancestors(n))
        {
            if (IsCallable(parent)) break;
            if (Kind(parent) == "statements")
            {
                foreach (int sibling in Named(parent).TakeWhile(child => !Contains(child, n)))
                {
                    if (Kind(sibling) != "jump_expression") continue;
                    string terminal = Text(tree.Children(sibling).FirstOrDefault(-1));
                    if (terminal is "return" or "throw")
                        return new("unreachable", terminal == "return" ? "after_return" : "after_throw");
                }
            }
            if (Kind(parent) != "if_expression") continue;
            if (Literal(tree.Field(parent, "condition")).Value is not BooleanLiteral test) continue;
            if (Contains(tree.Field(parent, test.Value ? "alternative" : "consequence"), n))
                return new("unreachable", test.Value ? "condition_always_true" : "condition_always_false");
        }
        return new("reachable");
    }

    private bool FixedText(int n, int depth = 0)
    {
        if (depth >= 8 || n < 0) return false;
        if (Literal(n, depth).Value is StringLiteral) return true;
        if (Kind(n) == "additive_expression" && tree.Children(n).Any(c => Text(c) == "+"))
            return Named(n).All(c => Literal(c, depth + 1).State == "known");
        return Kind(n) == "if_expression" && FixedText(Child(tree.Field(n, "consequence"), "string_literal"), depth + 1) &&
            FixedText(Child(tree.Field(n, "alternative"), "string_literal"), depth + 1);
    }

    private LiteralFact Literal(int n, int depth = 0)
    {
        if (n < 0 || depth >= 8) return new("unknown");
        if (Kind(n) == "boolean_literal") return new("known", new BooleanLiteral(Text(n) == "true"));
        if (Kind(n) is "integer_literal" or "real_literal") return new("known", new NumberLiteral(Text(n).Replace("_", "", StringComparison.Ordinal)));
        if (Kind(n) == "null_literal") return new("known", new NullLiteral());
        if (Kind(n) == "string_literal" && !Named(n).Any(child => Kind(child) is "interpolated_identifier" or "interpolated_expression"))
        {
            string text = Text(n);
            int quote = text.StartsWith("\"\"\"", StringComparison.Ordinal) ? 3 : 1;
            if (text.Length >= 2 * quote && (quote == 3 || !text.Contains('\\')))
                return new("known", new StringLiteral(text[quote..^quote]));
        }
        if (ConstantValue(n) is >= 0 and var constant) return Literal(constant, depth + 1);
        if (Kind(n) == "parenthesized_expression") return Literal(Named(n).FirstOrDefault(-1), depth + 1);
        if (Lookup(n) is { Mutable: false, Member: false, Value: >= 0 } b &&
            Callable(b.Declaration) == Callable(n) && !Changed(b, n)) return Literal(b.Value, depth + 1);
        return new("unknown");
    }
}
