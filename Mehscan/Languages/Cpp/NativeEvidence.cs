using AstGrep;

namespace Mehscan;

internal sealed record Callee(SourceMatch Observed, string Resolution, string? Canonical);
internal sealed record NativeEvidenceContext(bool Comment, Availability Availability, Reachability Reachability, Dictionary<string, LiteralFact> Literals);
internal sealed record CallEvidence(string Id, string RuleId, string Kind, string Capability, string Confidence, string[] CweCandidates,
    Location Location, string? EnclosingSymbol, Callee Callee, Dictionary<string, SourceMatch> Captures, Availability Availability,
    Reachability Reachability, Dictionary<string, LiteralFact> Literals, EvidenceProvenance Provenance, string[] Tags, string[]? RelatedEvidence = null) : EvidenceItem
{
    public NativeEvidenceContext Context => new(false, Availability, Reachability, Literals);
}

internal static class NativeEvidence
{
    public static readonly string[] RuleIds = [
        "c-native-buffer-write", "cpp-native-buffer-write", "c-native-external-input", "cpp-native-external-input",
        "c-format-string-output", "cpp-format-string-output", LocalBufferCapacity.CapacityRule, LocalBufferCapacity.TerminationRule
    ];

    private static bool Catalog(string name) => name is
        "rules/cwe-120/native-buffer-write.yml" or "rules/cwe-134/format-string.yml" or "rules/cwe-20/native-external-input.yml" or
        "rules/cwe-22/filesystem-access.yml" or "rules/cwe-22/path-canonicalization.yml" or "rules/cwe-78/process-execution.yml" or
        "rules/cwe-78/process-argument-separation.yml" or "rules/cwe-89/database-query.yml" or "rules/cwe-918/outbound-request.yml" or
        "rules/cwe-327/hash-algorithm.yml" or "rules/extended-boundaries.yml" or "rules/extended-database.yml";

    private static readonly Lazy<PatternSet<RulePattern>> C = new(() => Compile(Language.C));
    private static readonly Lazy<PatternSet<RulePattern>> Cpp = new(() => Compile(Language.Cpp));

    private static PatternSet<RulePattern> Compile(Language language) => RuleCatalog.Compile([language], Catalog)[language];

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        var documents = new NativeDocument?[files.Length];
        var indexes = new NativeCopyIndex?[files.Length];
        var reports = new FileEvidence<CallEvidence>[files.Length];
        using var timing = context.Profile?.Measure("native_source");

        Parallel.For(0, files.Length, context.Workers, i =>
        {
            using var analysis = context.Profile?.Measure("analysis");
            var file = files[i];
            var language = file.Language!.Value;
            string label = language == Language.C ? "c" : "cpp";
            try
            {
                var source = new SourceText(file, scanInput: true, context.Profile);
                SyntaxTree tree;
                using (context.Profile?.Measure("parse_context")) tree = new(language, source.Bytes);
                bool damaged = ParseErrors.HasUnsupported(tree);
                var doc = new NativeDocument(file, source, tree, damaged);
                indexes[i] = doc.IndexCopyContracts();
                documents[i] = doc;
                reports[i] = new(new(file.Relative, label, damaged ? "parse_failed" : "scanned", 0,
                    damaged ? "parser produced ERROR or missing nodes; retained evidence from intact syntax" : null), doc.Evidence, doc.Paths);
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                reports[i] = new(new(file.Relative, label, "unreadable", 0, e.Message), [], []);
            }
        });

        var project = new NativeCopyProject(indexes.OfType<NativeCopyIndex>());
        Parallel.For(0, files.Length, context.Workers, i =>
        {
            if (documents[i] is not {} doc || context.Changes != null && !context.Changes.ContainsKey(files[i].Relative)) return;
            using var analysis = context.Profile?.Measure("analysis");
            PatternSet<RulePattern> catalog;
            using (context.Profile?.Measure("rule_compilation"))
                catalog = (files[i].Language == Language.C ? C : Cpp).Value;
            doc.Collect(catalog, project);
            doc.RetainChanged(context.Changes?.GetValueOrDefault(files[i].Relative)?.ChangedLines);
            reports[i] = reports[i] with { Coverage = reports[i].Coverage with { EvidenceCount = doc.Evidence.Count } };
        });
        var rules = RuleIds.Concat(files.Any(f => f.Language == Language.C) && C.IsValueCreated ? C.Value.Items.Select(p => p.Definition.Id) : [])
            .Concat(files.Any(f => f.Language == Language.Cpp) && Cpp.IsValueCreated ? Cpp.Value.Items.Select(p => p.Definition.Id) : [])
            .Concat(reports.SelectMany(f => f.Evidence.Select(e => e.RuleId))).Distinct(StringComparer.Ordinal).ToArray();
        return new(reports, rules);
    }
}
