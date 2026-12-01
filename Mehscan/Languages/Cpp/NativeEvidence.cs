using AstGrep;

namespace Mehscan;

internal sealed record Callee(SourceMatch Observed, string Resolution, string? Canonical);
internal sealed record NativeEvidenceContext(bool Comment, Availability Availability, Reachability Reachability,
    Dictionary<string, LiteralFact> Literals, NativeHttpRoute[]? HttpRoutes = null, ResourcePolicy? ResourcePolicy = null,
    OperandFact[]? OperandFacts = null);
internal sealed record CallEvidence(string Id, string RuleId, string Kind, string Capability, string Confidence, string[] CweCandidates,
    Location Location, string? EnclosingSymbol, Callee Callee, Dictionary<string, SourceMatch> Captures, Availability Availability,
    Reachability Reachability, Dictionary<string, LiteralFact> Literals, EvidenceProvenance Provenance, string[] Tags, string[]? RelatedEvidence = null,
    [property: System.Text.Json.Serialization.JsonIgnore] NativeHttpRoute[]? HttpRoutes = null,
    [property: System.Text.Json.Serialization.JsonIgnore] ResourcePolicy? Policy = null,
    [property: System.Text.Json.Serialization.JsonIgnore] OperandFact[]? OperandFacts = null) : EvidenceItem
{
    public NativeEvidenceContext Context => new(false, Availability, Reachability, Literals, HttpRoutes, Policy, OperandFacts);
}

internal static class NativeEvidence
{
    internal const string ReviewRevision = "managed-native-effects-v1";

    public static readonly string[] RuleIds = [
        "c-native-buffer-write", "cpp-native-buffer-write", "c-native-external-input", "cpp-native-external-input",
        "c-format-string-output", "cpp-format-string-output", LocalBufferCapacity.CapacityRule, LocalBufferCapacity.TerminationRule
    ];

    private static bool SupportsRule(string id) => id is
        "c-native-buffer-write" or "cpp-native-buffer-write" or "c-format-string-output" or
        "cpp-format-string-output" or "c-native-external-input" or "cpp-native-external-input" or
        "c-filesystem-read" or "c-filesystem-write" or "cpp-filesystem-read" or "cpp-filesystem-write" or
        "c-path-canonicalization" or "cpp-path-canonicalization" or "c-openssl-hash-selection" or
        "cpp-openssl-hash-selection" or "c-process-argument-separation" or "cpp-process-argument-separation" or
        "c-process-execution" or "cpp-process-execution" or "c-sqlite-query" or "cpp-sqlite-query" or
        "c-client-database-query" or "cpp-client-database-query" or "c-libcurl-outbound-request" or
        "cpp-libcurl-outbound-request" or "c-libcurl-request-dispatch" or "cpp-libcurl-request-dispatch" or
        "c-extended-ldap-query" or "cpp-extended-ldap-query" or "c-extended-nosql-native" or
        "cpp-extended-nosql-native" or "cpp-extended-nosql-query";

    private static readonly Lazy<PatternSet<RulePattern>> C = new(() => Compile(Language.C));
    private static readonly Lazy<PatternSet<RulePattern>> Cpp = new(() => Compile(Language.Cpp));

    private static PatternSet<RulePattern> Compile(Language language) => RuleCatalog.Compile([language], SupportsRule)[language];

    internal static LanguageEvidence Scan(SourceFile[] files, ScanContext context)
    {
        var documents = new NativeDocument?[files.Length];
        var indexes = new NativeSourceIndex?[files.Length];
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
                indexes[i] = doc.IndexProjectContracts();
                documents[i] = doc;
                reports[i] = new(new(file.Relative, label, damaged ? "parse_failed" : "scanned", 0,
                    damaged ? "parser produced ERROR or missing nodes; retained evidence from intact syntax" : null), doc.Evidence, doc.Paths);
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                reports[i] = new(new(file.Relative, label, "unreadable", 0, e.Message), [], []);
            }
        });

        var project = new NativeSourceProject(indexes.OfType<NativeSourceIndex>());
        project.IndexInvalidationPrototypes(documents, context.Workers);
        Parallel.For(0, files.Length, context.Workers, i =>
        {
            if (documents[i] is not {} doc || context.Changes != null && !context.Changes.ContainsKey(files[i].Relative)) return;
            using var analysis = context.Profile?.Measure("analysis");
            PatternSet<RulePattern> catalog;
            using (context.Profile?.Measure("rule_compilation"))
                catalog = (files[i].Language == Language.C ? C : Cpp).Value;
            doc.Collect(catalog, project);
        });
        var recordTypes = NativeDocument.HeaderRecordResolver(documents, project);
        NativeDocument.LinkRequiredState(documents, project, recordTypes);
        NativeDocument.LinkPersistentOwnership(documents, recordTypes);
        NativeDocument.LinkCallbackLifetimes(documents, project, recordTypes);
        NativeDocument.LinkDrogonRoutes(documents);
        if (context.Changes != null) NativeDocument.RetainChanged(documents, context.Changes);
        for (int i = 0; i < reports.Length; i++)
            if (documents[i] is {} doc)
            {
                doc.DeduplicatePaths();
                reports[i] = reports[i] with { Coverage = reports[i].Coverage with { EvidenceCount = doc.Evidence.Count } };
            }
        var rules = RuleIds.Concat(files.Any(f => f.Language == Language.C) && C.IsValueCreated ? C.Value.Items.Select(p => p.Definition.Id) : [])
            .Concat(files.Any(f => f.Language == Language.Cpp) && Cpp.IsValueCreated ? Cpp.Value.Items.Select(p => p.Definition.Id) : [])
            .Concat(reports.SelectMany(f => f.Evidence.Select(e => e.RuleId))).Distinct(StringComparer.Ordinal).ToArray();
        return new(reports, rules);
    }
}
