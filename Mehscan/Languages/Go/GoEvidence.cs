using System.Globalization;
using AstGrep;

namespace Mehscan;

internal sealed record GoEvidence(string Id, string RuleId, string Kind, string Capability, Location Location,
    string? EnclosingSymbol, Dictionary<string, SourceMatch>? Captures, string[]? CweCandidates, string[] Tags,
    string Confidence, EvidenceProvenance Provenance, GoEvidenceContext Context, ResolvedSymbol? SymbolResolution = null,
    string[]? RelatedEvidence = null) : EvidenceItem;

internal sealed record GoEvidenceContext(bool Comment, Reachability Reachability, Availability Availability,
    Dictionary<string, LiteralFact>? Literals = null, OperandFact[]? OperandFacts = null);

internal sealed partial class GoDocument
{
    private const string CatalogEngine = "ast-grep 0.45.1";
    private const string ProjectEngine = "mehscan go-project-context 1";
    private const string PolicyEngine = "mehscan go-policy-context 1";
    private const string WebEngine = "mehscan go-web-context 1";
    private const string FsEngine = "mehscan go-filesystem-context 1";
    private const string GrpcEngine = "mehscan go-grpc-context 1";
    private const string LdapEngine = "mehscan go-ldap-context 1";
    private const string VulnerabilityEngine = "mehscan go-vulnerability-context 1";
    internal const string SqlResearchTag = "go-query:unresolved-operand-origin";
    internal const string FixedSqlProof = "fixed_go_sql_text";
    private static readonly Reachability Reachable = new("reachable");
    private static readonly Availability Always = new("always");
    private static readonly LiteralFact Unknown = new("unknown");
    private readonly Dictionary<(string Rule, int Node), Observation> observations = [];
    private IReadOnlyDictionary<string, RuleDefinition> definitions = null!;
    private GoProject? projectContext;
    private sealed record Observation(int Node, GoEvidence Item, Dictionary<string, int> Operands);
    internal List<GoEvidence> Evidence { get; } = [];
    internal List<DirectPath> Paths { get; } = [];
    internal IEnumerable<string> Rules => observations.Keys.Select(k => k.Rule);

    private static Dictionary<string, int> Operands(params ReadOnlySpan<(string Role, int Node)> slots)
    {
        Dictionary<string, int> result = new(slots.Length, StringComparer.Ordinal);
        foreach (var (role, node) in slots)
            if (node >= 0) result.Add(role, node);
        return result;
    }

    private static string[]? Cwes(params ReadOnlySpan<string> values) => values.IsEmpty ? null : values.ToArray();

    private void Catalog(int n, string id, Dictionary<string, int> operands, ResolvedSymbol? symbol = null,
        string? kind = null, string? capability = null, string[]? tags = null, OperandFact[]? facts = null)
    {
        if (!definitions.TryGetValue(id, out var rule)) return;
        Add(n, id, kind ?? rule.Kind, capability ?? rule.Capability, rule.Cwe.Length == 0 ? null : rule.Cwe,
            tags ?? rule.Tags, operands, CatalogEngine, rule.Confidence, rule.Version, symbol, facts);
    }

    private void Synthetic(int n, string id, string kind, string capability, string[]? cwes, string[] tags,
        Dictionary<string, int> operands, string engine = ProjectEngine, string confidence = "medium", OperandFact[]? facts = null) =>
        Add(n, id, kind, capability, cwes, tags, operands, engine, confidence, 1, null, facts);

    private void Add(int n, string id, string kind, string capability, string[]? cwes, string[] tags,
        Dictionary<string, int> operands, string engine, string confidence, int version, ResolvedSymbol? symbol, OperandFact[]? facts)
    {
        if (!Valid(n) || observations.ContainsKey((id, n))) return;
        var location = Location(n);
        string key = engine == CatalogEngine ? EvidenceId.For(Path, id, tree[n].Start, tree[n].End) :
            string.Create(CultureInfo.InvariantCulture, $"{Path}:{tree[n].Start}:{tree[n].End}:{id}");
        var captures = operands.Count == 0 ? null : operands.ToDictionary(p => p.Key, p => Capture(p.Value));
        var literals = engine != CatalogEngine || operands.Count == 0 ? null : operands.ToDictionary(p => p.Key, p => Literal(p.Value));
        var item = new GoEvidence(key, id, kind, capability, location, Enclosing(n), captures, cwes, tags, confidence,
            new("ast", engine, version), new(false, Reachable, Always, literals, facts), symbol);
        observations.Add((id, n), new(n, item, operands));
    }

    private LiteralFact Literal(int n)
    {
        n = Unwrap(n);
        if (String(n) is {} text) return new("known", new StringLiteral(text));
        return Kind(n) switch
        {
            "int_literal" or "float_literal" => new("known", new NumberLiteral(Text(n).Replace("_", "", StringComparison.Ordinal))),
            "true" => new("known", new BooleanLiteral(true)),
            "false" => new("known", new BooleanLiteral(false)),
            "nil" => new("known", new NullLiteral()),
            "identifier" => new("unknown", References: [Text(n)]),
            _ => Unknown
        };
    }

    internal void Collect(PatternSet<RulePattern> catalog, IReadOnlyDictionary<string, RuleDefinition> rules, GoProject project)
    {
        definitions = rules;
        projectContext = project;
        CollectRules(catalog);
        foreach (int node in calls)
        {
            var call = Site(node);
            CollectRequest(call);
            CollectDatabase(call);
            CollectProcess(call);
            CollectFile(call);
            CollectWebCall(call);
            CollectLdap(call);
            CollectIdentity(call);
        }
        CollectSelectors();
        CollectConfiguration();
    }

    internal void Finish(ChangedRange[]? changed)
    {
        FinalizeSql();
        using (source.Profile?.Measure("security_paths")) CollectPaths();
        if (changed is { Length: > 0 })
            Paths.RemoveAll(path => !path.Steps.Any(step => step.Location.Path == Path && Scanner.Overlaps(changed, step.Location)));
        var retained = changed is { Length: > 0 } ? Paths.SelectMany(path => path.Steps).Select(s => s.EvidenceId).ToHashSet(StringComparer.Ordinal) : null;
        Evidence.AddRange(observations.Values.Select(o => o.Item)
            .Where(e => retained == null || Scanner.Overlaps(changed!, e.Location) || retained.Contains(e.Id))
            .OrderBy(e => e.Location.Start.ByteOffset).ThenBy(e => e.RuleId, StringComparer.Ordinal).ThenBy(e => e.Location.End.ByteOffset));
    }
}
