using System.Globalization;
using System.Text;
using System.Text.Json.Serialization;

namespace Mehscan;

internal sealed record EvidenceProvenance(string Resolution, string Engine, int RuleVersion);
internal sealed record Reachability(string State, string? Reason = null);
internal sealed record Availability(string State, string? Condition = null);
internal sealed record ResolvedSymbol(string Canonical, string Observed, string Method, string Confidence);
internal sealed record ResourcePolicy(string State, string Basis);
internal sealed record OperandFact(string Role, string Kind, Location Location, string Value, string[] RemainingChecks);
internal sealed record EvidenceCoverage(string Path, string Language, string Status, int EvidenceCount, string? Detail = null);
internal sealed record ConfigurationDependency(SourceMatch Declaration, string SourceSha256, string TargetPath);
internal sealed record SourceConfiguration(Availability Availability, ConfigurationDependency[] Dependencies);
internal sealed record EvidenceReport(string SchemaVersion, string Root, string[] ImplementedRules, EvidenceCoverage[] Coverage,
    EvidenceItem[] Evidence, ImpactScope? ImpactScope, DirectPath[]? SecurityPaths = null)
{
    [JsonIgnore] internal Dictionary<string, SourceConfiguration>? Configurations { get; init; }
    [JsonIgnore] internal string[] Diagnostics { get; init; } = [];
}

[JsonDerivedType(typeof(CallEvidence))]
[JsonDerivedType(typeof(RubyEvidence))]
[JsonDerivedType(typeof(PythonEvidence))]
[JsonDerivedType(typeof(PhpEvidence))]
[JsonDerivedType(typeof(JavaScriptEvidence))]
[JsonDerivedType(typeof(JavaEvidence))]
[JsonDerivedType(typeof(KotlinEvidence))]
[JsonDerivedType(typeof(GoEvidence))]
[JsonDerivedType(typeof(RustEvidence))]
[JsonDerivedType(typeof(DotnetEvidence))]
internal abstract record EvidenceItem;

internal sealed record PathStep(string Kind, Location Location, string? EvidenceId, string? Symbol = null);
internal sealed record PathProvenance(string Engine, int MaximumPropagationDepth);
internal sealed record DirectPath(string Id, string SourceEvidenceId, string SinkEvidenceId, string Capability,
    string[] CweCandidates, string State, PathStep[] Steps, string[]? UncertaintyReasons, PathProvenance Provenance,
    string[]? ProtectionEvidenceIds = null);

internal static class EvidenceId
{
    public static string For(string path, string rule, int start, int end) =>
        Hash("ev-", string.Create(CultureInfo.InvariantCulture, $"{path}\0{rule}\0{start}\0{end}"));

    public static string Hash(string prefix, string key)
    {
        ulong hash = 0xcbf29ce484222325;
        foreach (byte b in Encoding.UTF8.GetBytes(key)) hash = unchecked((hash ^ b) * 0x100000001b3);
        return $"{prefix}{hash:x16}";
    }
}
