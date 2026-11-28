namespace Mehscan;

internal sealed record DotnetEvidence(string Id, string RuleId, string Kind, string Capability, Location Location,
    string? EnclosingSymbol, Dictionary<string, SourceMatch> Captures, string[]? CweCandidates, string[] Tags,
    string Confidence, EvidenceProvenance Provenance, DotnetContext Context, string[]? RelatedEvidence = null) : EvidenceItem;
internal sealed record DotnetContext(bool Comment, Reachability Reachability, Availability Availability,
    Dictionary<string, LiteralFact>? Literals = null);
