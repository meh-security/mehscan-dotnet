using System.Globalization;

namespace Mehscan;

internal static partial class Program
{
    private static string RequireOption(Dictionary<string, string> options, string name) =>
        options.TryGetValue(name, out string? value) ? value : throw new ArgumentException($"Expected {name}");

    private static int ReadPositiveNumber(Dictionary<string, string> options, string name, int? fallback = null)
    {
        if (!options.ContainsKey(name) && fallback.HasValue) return fallback.Value;
        return int.TryParse(RequireOption(options, name), out int number) && number > 0
            ? number : throw new ArgumentException($"Expected a positive integer for {name}");
    }

    private static int ReadNonNegativeSetting(Dictionary<string, string> options, string name, int fallback)
    {
        if (!options.TryGetValue(name, out var value)) return fallback;
        return int.TryParse(value, NumberStyles.None, null, out int number)
            ? number : throw new ArgumentException($"Expected a nonnegative integer for {name}");
    }

    private static bool ReadReviewFlag(Dictionary<string, string> options, string name) =>
        options.GetValueOrDefault(name)?.ToLowerInvariant() switch
        {
            null or "false" or "no" or "0" => false,
            "true" or "yes" or "1" => true,
            _ => throw new ArgumentException($"Expected true or false for {name}")
        };

    private static ChangeRequest? ReadChanges(Repository repo, Dictionary<string, string> options, string defaultMode) =>
        ChangeRequest.Read(repo, options.GetValueOrDefault("--changed-from"), options.GetValueOrDefault("--files-from"),
            options.GetValueOrDefault("--target"), options.ContainsKey("--merge-base"), options.GetValueOrDefault("--diff-mode"), defaultMode);

    private static BundleOptions ReadBundleOptions(Dictionary<string, string> options) => new(
        Inventory: options.GetValueOrDefault("--inventory"),
        ReviewIds: options.GetValueOrDefault("--review-ids")?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
        Ledger: options.GetValueOrDefault("--ledger"),
        RepositoryKey: options.GetValueOrDefault("--repository-key"),
        SourceRepositoryKey: options.GetValueOrDefault("--source-repository-key"),
        ScopeLabel: options.GetValueOrDefault("--scope-label"),
        Project: options.GetValueOrDefault("--project"),
        Revision: options.GetValueOrDefault("--revision"));

    private static InventoryQuery ReadInventoryQuery(Dictionary<string, string> options)
    {
        ulong? Count(string key) => options.GetValueOrDefault(key) is not {} text ? null :
            ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out ulong result) ? result :
            throw new ArgumentException($"Expected a nonnegative integer for {key}");
        return new(Selection: options.GetValueOrDefault("--selection"), Grouping: options.GetValueOrDefault("--group-by"),
            OperandKind: options.GetValueOrDefault("--operand-kind"), Capability: options.GetValueOrDefault("--capability"),
            PathPrefix: options.GetValueOrDefault("--path-prefix"), Cwe: options.GetValueOrDefault("--cwe"),
            Contract: options.GetValueOrDefault("--contract"), Ledger: options.GetValueOrDefault("--ledger"),
            Offset: Count("--offset") ?? 0, Limit: Count("--limit"));
    }

    private static string[] AllowedOptions(string command) => command switch
    {
        "scan" => ["--timings", "--format", "--include-tests", "--jobs", "--changed-from", "--files-from", "--diff-mode", "--target", "--merge-base"],
        "source" => ["--path", "--start-line", "--end-line"],
        "source-review-admit" => ["--inventory", "--input", "--source-plan", "--output"],
        "source-review-check" => ["--inventory", "--input", "--source-plan"],
        "source-review-plan" => ["--close-receipt", "--inventory", "--review-ids", "--include-supporting-source"],
        "review-facts" => ["--inventory", "--notes", "--facts", "--output", "--contract", "--runtime"],
        "review-inventory" => ["--changed-from", "--files-from", "--diff-mode", "--target", "--merge-base", "--continue-from", "--marker-page", "--output", "--repository-key", "--source-repository-key", "--include-review-material", "--timings", "--syntax-cache"],
        "state-work" => ["--project-run", "--claim", "--store", "--stream", "--inventory", "--source-root", "--generation", "--owner", "--review-ids", "--resume-only", "--assignment", "--read-completed-assignment", "--skill-root", "--provider-contract", "--memory-mode", "--memory-store", "--deployment"],
        "state-allocate" => ["--project-run", "--claim", "--store", "--stream", "--inventory", "--source-root", "--generation", "--owner", "--work-package", "--worker", "--reserve-calls", "--operation-key", "--skill-root", "--provider-contract", "--memory-mode", "--memory-store", "--deployment"],
        "state-release" => ["--project-run", "--claim","--store", "--stream", "--repository-key", "--generation", "--owner", "--operation-key", "--assignment"],
        "state-pending" or "state-pending-batch" or "state-fact" => ["--project-run", "--claim", "--store", "--stream", "--inventory", "--source-root", "--generation", "--owner", "--input", "--operation-key"],
        "state-model-checkpoint" => ["--project-run", "--claim", "--store", "--stream", "--inventory", "--source-root", "--generation", "--owner", "--input", "--operation-key", "--memory-store", "--memory-mode", "--evidence-directory", "--deployment"],
        "state-plan" => ["--work-package","--project-run", "--claim", "--store", "--stream", "--inventory", "--source-root", "--generation", "--owner", "--input", "--expected-plan-id", "--operation-key", "--skill-root", "--provider-contract", "--memory-mode", "--memory-store", "--deployment"],
        "state-claim" => ["--close-receipt", "--policy","--project-run", "--store", "--stream", "--inventory", "--source-root", "--attempt-id", "--expected-generation", "--operation-key", "--coordination-key", "--retry", "--parent-model-claim", "--deployment"],
        "state-record" => ["--work-package", "--assignment", "--skill-root", "--provider-contract", "--review-execution","--project-run", "--claim", "--store", "--stream", "--inventory", "--source-root", "--run", "--generation", "--owner", "--operation-key", "--allow-partial", "--reviewer", "--supersessions", "--memory-mode", "--memory-store", "--deployment"],
        "state-end" => ["--project-run", "--claim", "--store", "--stream", "--repository-key", "--generation", "--owner", "--operation-key", "--status", "--memory-mode", "--memory-store", "--inventory", "--source-root", "--deployment"],
        "state-status" or "state-history" => ["--project-run", "--store", "--stream", "--inventory", "--repository-key"],
        "state-runtime-template" => ReviewBundles.RuntimeOptions,
        "state-plan-template" => [.. ReviewBundles.RuntimeOptions, "--inventory", "--source-root", "--project-run", "--selection"],
        "memory-knowledge-put" => ["--source-root", "--inventory", "--input", "--store"],
        "memory-knowledge-list" => ["--source-root", "--inventory", "--item", "--history", "--store"],
        "memory-knowledge-withdraw" => ["--source-root", "--inventory", "--item", "--author", "--expected-revision", "--store"],
        "memory-lead-import" => ["--source-root", "--inventory", "--sarif", "--store"],
        "memory-lead-list" => ["--source-root", "--inventory", "--artifact", "--store"],
        "memory-lead-match" => ["--project-run", "--artifact", "--input", "--output"],
        "memory-detection-feedback" => ["--project-run", "--input"],
        "memory-lead-propose" => ["--project-run", "--artifact", "--origin", "--threat-model", "--packet", "--input", "--model"],
        "memory-model-import" => ["--source-root", "--inventory", "--input", "--store"],
        "memory-model-list" => ["--source-root", "--inventory", "--model", "--revision", "--store"],
        "memory-model-work" => ["--project-run", "--model", "--history"],
        "memory-model-delta" => ["--project-run", "--baseline"],
        "memory-review-delta" => ["--close-receipt", "--project-run", "--baseline"],
        "memory-model-decide" => ["--project-run", "--input"],
        "memory-case-export" or "memory-case-open" => ["--project-run", "--output"],
        "memory-case-restore" => ["--project-run", "--input"],
        "memory-case-history" => ["--project-run"],
        "memory-import-legacy" => ["--store", "--legacy", "--origin", "--legacy-objects"],
        "memory-legacy-history" => ["--store", "--origin", "--assessment"],
        "memory-shared-facts" => ["--source-root", "--inventory", "--store", "--input"],
        "memory-prepare" => ["--source-root","--inventory","--state-store","--stream","--generation","--owner","--skill-root","--provider-contract","--review-ids","--store","--memory-mode","--deployment"],
        "memory-reuse" => ["--source-root","--inventory","--state-store","--stream","--owner","--work-package","--skill-root","--provider-contract","--batch","--operation-key","--store","--deployment"],
        "memory-export" => ["--close-receipt", "--source-root", "--inventory", "--stream", "--batch", "--store"],
        "memory-retain" => ["--source-root", "--inventory", "--stream", "--state-store", "--store", "--generation"],
        "memory-location" => ["--source-root", "--inventory"],
        "memory-compare" => ["--source-root", "--inventory", "--stream", "--store", "--batch"],
        "memory-assessments" => ["--source-root", "--inventory", "--stream", "--store"],
        "memory-sync-stage" => ["--replica", "--remote", "--publisher-label", "--source-root", "--repository-key", "--inventory", "--stream", "--batch", "--store", "--close-receipt", "--resolution"],
        "memory-sync-status" or "memory-sync-push" or "memory-sync-init" or "memory-sync-pull" or "memory-sync-checkpoint" => ["--replica", "--remote", "--repository-key", "--source-root"],
        "memory-sync-context" => ["--replica", "--remote", "--repository-key", "--source-root", "--inventory", "--stream"],
        "memory-snapshot" => ["--source-root", "--inventory", "--store", "--base"],
        "project-prepare" => ["--config", "--output", "--stream", "--base", "--artifact", "--pull", "--base-inventory", "--memory-mode", "--deployment", "--syntax-cache"],
        "project-bind" => ["--source-root", "--inventory", "--stream", "--store", "--memory-store", "--memory-mode", "--deployment"],
        "project-resolve" => ["--project-run"],
        "review-bundles" => ["--context-lines", "--max-bytes", "--max-reviews", "--max-total-reviews", "--output", "--inventory", "--review-ids", "--ledger", "--timings", "--include-review-material", "--repository-key", "--source-repository-key", "--scope-label", "--project", "--revision"],
        "review-jobs" or "review-tasks" => ["--context-lines", "--limit", "--offset", "--include-review-material", "--repository-key", "--source-repository-key"],
        "review-ledger" => ["--inventory", "--history", "--output"],
        "review-inventory-list" => ["--inventory", "--ledger", "--selection", "--capability", "--cwe", "--path-prefix",
            "--contract", "--operand-kind", "--group-by", "--offset", "--limit"],
        "review-bundle-summary" => ["--run", "--responses", "--source-root", "--allow-partial"],
        "review-bundle-finalize" => ["--bundle", "--draft", "--journal-dir", "--source-root", "--output"],
        "review-bundle-triage" => ["--bundle", "--responses", "--source-root", "--summary"],
        "review-card" => ["--bundle", "--review-id"],
        "review-bundle-list" or "review-sweep" => ["--bundle"],
        "review-response-schema" => ["--bundle", "--output"],
        "review-bundle-diff" => ["--before", "--after"],
        "native-call-sites" => ["--callee", "--path", "--limit"],
        "rust-advisories" => ["--database", "--include-informational", "--output"],
        "provenance" => ["--inventory", "--path-prefix", "--limit"],
        "outline" => ["--path"],
        "import-targets" => ["--path"],
        "export-target" => ["--path", "--name"],
        "enclosing" => ["--evidence-id"],
        "funnel" => [],
        "evidence" => ["--kind", "--capability", "--language", "--path", "--limit"],
        "units" => ["--kind", "--capability", "--language", "--path", "--limit", "--context-lines"],
        "enclosing-at" => ["--path", "--line"],
        "imports" or "paths" => ["--name", "--limit"],
        "references" => ["--symbol", "--path", "--path-prefix", "--limit", "--summary"],
        "symbol" => ["--name", "--limit", "--path", "--path-prefix"],
        "structural" => ["--path", "--pattern", "--limit", "--language"],
        _ => throw new ArgumentException("Unknown command. Run mehscan --help for supported commands")
    };
}
