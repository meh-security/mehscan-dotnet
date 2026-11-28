namespace Mehscan;

internal sealed record JavaScriptEvidence(string Id, string RuleId, string Kind, string Capability, Location Location,
    string? EnclosingSymbol, Dictionary<string, SourceMatch>? Captures, string[]? CweCandidates, string[] Tags,
    string Confidence, EvidenceProvenance Provenance, JavaScriptContext Context, ResolvedSymbol? SymbolResolution, string[]? RelatedEvidence = null) : EvidenceItem;
internal sealed record JavaScriptContext(bool Comment, Reachability Reachability, Availability Availability,
    Dictionary<string, LiteralFact>? Literals, string? RuntimeEnvironment, OperandFact[]? OperandFacts = null, JavaScriptRoute[]? HttpRoutes = null, JavaScriptTransform? ValueTransform = null, ResourcePolicy? ResourcePolicy = null);
internal sealed record JavaScriptTransform(string OutputFormat, int ExactLength, string Algorithm);
