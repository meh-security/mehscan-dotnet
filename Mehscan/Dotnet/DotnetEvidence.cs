namespace Mehscan;

internal sealed record DotnetEvidence(string Id, string RuleId, string Kind, string Capability, Location Location,
    string? EnclosingSymbol, Dictionary<string, SourceMatch>? Captures, string[]? CweCandidates, string[] Tags,
    string Confidence, EvidenceProvenance Provenance, DotnetContext Context, string[]? RelatedEvidence = null, DotnetSymbol? SymbolResolution = null) : EvidenceItem;
internal sealed record DotnetSymbol(string Canonical, string Observed, string Method, string Confidence);
internal sealed record DotnetContext(bool Comment, Reachability Reachability, Availability Availability,
    Dictionary<string, LiteralFact>? Literals = null, OperandFact[]? OperandFacts = null, ResourcePolicy? ResourcePolicy = null);
internal sealed record ResourcePolicy(string State, string Basis);
