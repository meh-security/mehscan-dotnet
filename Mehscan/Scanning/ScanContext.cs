namespace Mehscan;

internal sealed class ScanContext(List<SourceFile> discovered, ImpactScope? scope, int jobs, bool includeTests, ScanProfile? profile,
    bool includeReviewQuestions = false, CsharpSyntaxCache? csharpSyntax = null)
{
    public List<SourceFile> Discovered => discovered;
    public bool IncludeReviewQuestions => includeReviewQuestions;
    public bool IncludeTests => includeTests;
    public bool IsImpactScan => scope?.ResultPolicy == "impact_scope";
    public ScanProfile? Profile => profile;
    internal CsharpSyntaxCache? CsharpSyntax => csharpSyntax;
    internal JavaProject? JavaTypes { get; set; }
    public ParallelOptions Workers { get; } = new() { MaxDegreeOfParallelism = jobs };
    public Dictionary<string, ChangedFile>? Changes { get; } = scope?.ResultPolicy == "changed_locations"
        ? scope.ChangedFiles.ToDictionary(f => f.Path, StringComparer.Ordinal) : null;

    internal bool MatchesChangedScope(Location location) => Changes == null ||
        Changes.TryGetValue(location.Path, out var file) &&
        (file.ChangedLines is not { Length: > 0 } lines || Scanner.Overlaps(lines, location));
}
