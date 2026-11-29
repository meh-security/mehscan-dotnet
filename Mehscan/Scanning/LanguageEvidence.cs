namespace Mehscan;

internal abstract record FileEvidence(EvidenceCoverage Coverage, List<DirectPath> Paths)
{
    public abstract IReadOnlyList<EvidenceItem> Items { get; }
}

// Each analyzer can finish and filter its strongly typed list in place.
internal sealed record FileEvidence<T>(EvidenceCoverage Coverage, List<T> Evidence, List<DirectPath> Paths)
    : FileEvidence(Coverage, Paths) where T : EvidenceItem
{
    public override IReadOnlyList<EvidenceItem> Items => Evidence;
}

internal sealed record LanguageEvidence(FileEvidence[] Files, string[] Rules, string[]? Diagnostics = null,
    Dictionary<string, SourceConfiguration>? Configurations = null);
