using System.Globalization;
using AstGrep;

namespace Mehscan;

internal sealed record JavaEvidence(string Id, string RuleId, string Kind, string Capability, Location Location,
    string? EnclosingSymbol, Dictionary<string, SourceMatch>? Captures, string[]? CweCandidates, string[] Tags,
    string Confidence, EvidenceProvenance Provenance, JavaEvidenceContext Context, ResolvedSymbol? SymbolResolution = null,
    string[]? RelatedEvidence = null) : EvidenceItem;
internal sealed record JavaEvidenceContext(bool Comment, Reachability Reachability, Availability Availability,
    Dictionary<string, LiteralFact>? Literals = null, OperandFact[]? OperandFacts = null, ResourcePolicy? ResourcePolicy = null);

internal sealed partial class JavaDocument
{
    private const string AstGrepEngine = "ast-grep 0.45.1";
    private const string FrameworkEngine = "mehscan java-exact-framework-sinks 1";
    private static readonly Availability Always = new("always");
    private static readonly Reachability Reachable = new("reachable");
    private static readonly LiteralFact Unknown = new("unknown");
    private readonly Dictionary<(string Rule, int Node), Observation> observations = [];
    private JavaProject project = JavaProject.Empty;
    private sealed record Observation(int Node, JavaEvidence Item, Dictionary<string, int> Operands);

    internal List<JavaEvidence> Evidence { get; } = [];
    internal List<DirectPath> Paths { get; } = [];
    internal IEnumerable<string> ObservedRules => observations.Keys.Select(key => key.Rule);

    internal void Collect(PatternSet<RulePattern> catalog, JavaProject context)
    {
        project = context;
        CollectDeclarative(catalog);
        CollectIngress();
        CollectJaxRsEntrypoints();
        CollectPersistence();
        CollectFiles();
        CollectNetwork();
        CollectSerialization();
        CollectOutput();
        CollectCrypto();
        CollectWebPolicy();
        CollectProcess();
        CollectIdentity();
        CollectTokenLifecycle();
        CollectUploadPolicy();
        CollectRepositoryDeclarations();
    }

    internal void Finish(ChangedRange[]? changed)
    {
        CollectModelWrites();
        using (source.Profile?.Measure("security_paths")) CollectPaths();
        IEnumerable<JavaEvidence> evidence = observations.Values.Select(o => o.Item);
        if (changed is { Length: > 0 })
        {
            Paths.RemoveAll(path => !path.Steps.Any(step => step.Location.Path == Path && Scanner.Overlaps(changed, step.Location)));
            var required = Paths.SelectMany(path => path.Steps).Select(step => step.EvidenceId).Where(id => id != null).ToHashSet(StringComparer.Ordinal);
            evidence = evidence.Where(item => required.Contains(item.Id) || Scanner.Overlaps(changed, item.Location));
        }
        Evidence.AddRange(evidence.OrderBy(e => e.Location.Start.ByteOffset).ThenBy(e => e.RuleId, StringComparer.Ordinal).ThenBy(e => e.Id, StringComparer.Ordinal));
    }

    private JavaEvidence? Add(int n, string rule, string kind, string capability, Dictionary<string, int> operands, string[]? cwes,
        string[] tags, string confidence, string engine, ResolvedSymbol? symbol = null, int version = 1, bool evaluate = true,
        string[]? related = null, ResourcePolicy? policy = null, OperandFact[]? operandFacts = null)
    {
        if (!Valid(n)) return null;
        if (observations.TryGetValue((rule, n), out var existing)) return existing.Item;
        var range = tree[n];
        var captures = operands.Count > 0 ? operands.Where(p => p.Value >= 0).ToDictionary(p => p.Key, p => Capture(p.Value), StringComparer.Ordinal) : null;
        var facts = evaluate && captures is { Count: > 0 } ? captures.Keys.ToDictionary(role => role, role => Literal(operands[role]), StringComparer.Ordinal) : null;
        if (facts != null && tags.Contains("dynamic-query-operand"))
            foreach (string role in new[] { "query", "dynamic_operand" })
                if (facts.GetValueOrDefault(role)?.Value is StringLiteral) facts[role] = Unknown;
        var id = engine == AstGrepEngine ? EvidenceId.For(Path, rule, range.Start, range.End) :
            string.Create(CultureInfo.InvariantCulture, $"{Path}:{range.Start}:{range.End}:{rule}");
        var item = new JavaEvidence(id, rule, kind, capability, Location(n), Enclosing(n), captures, cwes is { Length: > 0 } ? cwes : null, tags, confidence,
            new("ast", engine, version), new(false, Reach(n), Always, facts, operandFacts, policy), symbol, related);
        observations.Add((rule, n), new(n, item, operands));
        return item;
    }

    private ResolvedSymbol Symbol(int n, string owner, string? method = null, bool declaration = false)
    {
        bool constructor = Kind(n) == "object_creation_expression";
        string name = method ?? Operation(n);
        string canonical = constructor ? owner : owner + "." + name;
        string observed = constructor ? FieldText(n, "type") : Receiver(n) is int receiver && receiver >= 0 ? Text(receiver) + "." + name : name;
        string binding = declaration ? "alias" : observed == canonical ? "exact" : "imported_namespace";
        return new(canonical, observed, binding, "high");
    }

    private Reachability Reach(int n)
    {
        foreach (int enclosing in tree.Ancestors(n))
        {
            if (MethodDeclaration(Kind(enclosing))) break;
            if (Kind(enclosing) is not ("if_statement" or "while_statement" or "for_statement" or "ternary_expression")) continue;
            int condition = Field(enclosing, "condition");
            if (Literal(condition).Value is not BooleanLiteral flag) continue;
            if (!flag.Value && (Contains(Field(enclosing, "consequence"), n) || Contains(Field(enclosing, "body"), n)) ||
                flag.Value && Contains(Field(enclosing, "alternative"), n))
                return new("unreachable", "constant branch condition");
        }
        return Reachable;
    }

    private LiteralFact Literal(int n, int depth = 0)
    {
        if (depth >= 8 || n < 0) return Unknown;
        n = Unwrap(n);
        string kind = Kind(n);
        switch (kind)
        {
            case "true" or "false" or "boolean_literal":
                return new("known", new BooleanLiteral(Text(n) == "true"));
            case "null_literal":
                return new("known", new NullLiteral());
            case "decimal_integer_literal" or "hex_integer_literal" or "binary_integer_literal" or "octal_integer_literal" or
                "decimal_floating_point_literal" or "hex_floating_point_literal":
                return new("known", new NumberLiteral(Text(n).Replace("_", "", StringComparison.Ordinal)));
            case "string_literal" or "character_literal":
                var text = Text(n);
                if (text.Length < 2 || text.StartsWith("\"\"\"", StringComparison.Ordinal)) return Unknown;
                return new("known", new StringLiteral(text[1..^1].Replace("\\n", "\n").Replace("\\r", "\r").Replace("\\t", "\t")
                    .Replace("\\\"", "\"").Replace("\\'", "'").Replace("\\\\", "\\")));
            case "identifier" or "field_access":
                if (Lookup(n) is {} binding && !binding.IsField && Stable(binding, n))
                {
                    var fact = Literal(binding.Value, depth + 1);
                    return fact with { References = [Text(n), .. fact.References ?? []] };
                }
                return new("unknown", References: [Text(n)]);
            case "binary_expression" when FieldText(n, "operator") == "+":
                var left = Literal(Field(n, "left"), depth + 1);
                var right = Literal(Field(n, "right"), depth + 1);
                var refs = (left.References ?? []).Concat(right.References ?? []).Distinct(StringComparer.Ordinal).ToArray();
                if (left.Value is StringLiteral a && right.Value is StringLiteral b)
                    return new("known", new StringLiteral(a.Value + b.Value), References: refs.Length == 0 ? null : refs);
                var fragments = Fragments(left).Concat(Fragments(right)).ToArray();
                return fragments.Length == 0 ? new("unknown", References: refs.Length == 0 ? null : refs) :
                    new("partial", ConstantFragments: fragments, References: refs.Length == 0 ? null : refs);
            case "class_literal":
                return new("known", new EnumLiteral(Text(n)));
            default:
                return Unknown;
        }

        static IEnumerable<string> Fragments(LiteralFact fact) =>
            fact.Value is StringLiteral literal ? [literal.Value] : fact.ConstantFragments ?? [];
    }
}
