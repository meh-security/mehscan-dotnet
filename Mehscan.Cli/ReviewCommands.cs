using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class Program
{
    private static void RunReview(string command, string root, Dictionary<string, string> options)
    {
        switch (command)
        {
            case "source-review-check" or "source-review-admit":
                Write(ReviewBundles.SourceCheck(root, RequireOption(options, "--inventory"), RequireOption(options, "--input"), options.GetValueOrDefault("--source-plan"),
                    command == "source-review-admit" ? RequireOption(options, "--output") : null), OutputContext.Default.JsonObject);
                return;

            case "source-review-plan":
            {
                if (options.TryGetValue("--close-receipt", out var close))
                {
                    if (root != "." || options.ContainsKey("--inventory") || options.ContainsKey("--review-ids")) throw new ArgumentException("--close-receipt supplies the inventory, source root and review selection");
                    Write(ReviewBundles.SourcePlanFromClose(close, ReadReviewFlag(options, "--include-supporting-source")), OutputContext.Default.JsonObject);
                    return;
                }
                string[] ids = (options.GetValueOrDefault("--review-ids") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries);
                Write(ReviewBundles.SourcePlan(root, RequireOption(options, "--inventory"), ids, ReadReviewFlag(options, "--include-supporting-source")), OutputContext.Default.JsonObject);
                return;
            }
            case "review-bundles":
                Write(ReviewBundles.BuildRun(root, RequireOption(options, "--output"), ReadNonNegativeSetting(options, "--context-lines", 8), ReadReviewFlag(options, "--include-review-material"),
                    ReadNonNegativeSetting(options, "--max-bytes", 512 * 1024), ReadNonNegativeSetting(options, "--max-reviews", 20), options.ContainsKey("--max-total-reviews") ? ReadPositiveNumber(options, "--max-total-reviews") : null,
                    ReadBundleOptions(options), ReadReviewFlag(options, "--timings") ? Console.Error : null), OutputContext.Default.JsonObject);
                return;

            case "review-jobs" or "review-tasks":
                Write(ReviewBundles.BuildJobs(root, ReadNonNegativeSetting(options, "--limit", 100), ReadNonNegativeSetting(options, "--offset", 0), ReadNonNegativeSetting(options, "--context-lines", 8),
                    ReadReviewFlag(options, "--include-review-material"), options.GetValueOrDefault("--repository-key"), options.GetValueOrDefault("--source-repository-key"),
                    command == "review-tasks"), OutputContext.Default.JsonObject);
                return;

            case "review-facts":
                Write(ReviewBundles.ReviewFacts(RequireOption(options, "--inventory"), root, options.GetValueOrDefault("--notes"), options.GetValueOrDefault("--facts"),
                    options.GetValueOrDefault("--output"), options.GetValueOrDefault("--contract"), options.GetValueOrDefault("--runtime")), OutputContext.Default.JsonObject);
                return;

            case "review-inventory":
                RunReviewInventory(root, options);
                return;
            case "review-ledger":
                Write(ReviewBundles.BuildLedger(RequireOption(options, "--inventory"), RequireOption(options, "--history"), RequireOption(options, "--output")), OutputContext.Default.JsonObject);
                return;

            case "review-inventory-list":
                Write(ReviewBundles.InventoryList(RequireOption(options, "--inventory"), ReadInventoryQuery(options)), OutputContext.Default.JsonObject);
                return;

            case "review-sweep" or "review-card":
            {
                var view = ReviewBundles.View(RequireOption(options, "--bundle"), command == "review-card" ? RequireOption(options, "--review-id") : null);
                if (command == "review-sweep")
                {
                    using var stdout = Console.OpenStandardOutput();
                    using var writer = new Utf8JsonWriter(stdout);
                    view.WriteTo(writer);
                    writer.Flush();
                    stdout.WriteByte((byte)'\n');
                }
                else Write(view, OutputContext.Default.JsonObject);
                return;
            }
            case "review-bundle-summary":
                Write(ReviewBundles.Summary(RequireOption(options, "--run"), options.GetValueOrDefault("--responses"), options.GetValueOrDefault("--source-root"),
                    ReadReviewFlag(options, "--allow-partial")), OutputContext.Default.JsonObject);
                return;

            case "review-bundle-finalize":
                ReviewBundles.FinalizeDraft(RequireOption(options, "--bundle"), RequireOption(options, "--draft"), RequireOption(options, "--journal-dir"), RequireOption(options, "--source-root"), RequireOption(options, "--output"));
                return;

            case "review-bundle-triage":
                Write(ReviewBundles.Triage(RequireOption(options, "--bundle"), RequireOption(options, "--responses"), options.GetValueOrDefault("--source-root"),
                    ReadReviewFlag(options, "--summary")), OutputContext.Default.JsonObject);
                return;

            case "review-bundle-list":
                Write(ReviewBundles.List(RequireOption(options, "--bundle")), OutputContext.Default.BundleList);
                return;

            case "review-bundle-diff":
                Write(ReviewBundles.Diff(RequireOption(options, "--before"), RequireOption(options, "--after")), OutputContext.Default.BundleDiff);
                return;

            case "review-response-schema":
                WriteResult(ReviewBundles.ResponseSchema(RequireOption(options, "--bundle")), OutputContext.Default.JsonObject, options.GetValueOrDefault("--output"));
                return;

            default:
                throw new InvalidOperationException($"Unexpected command: {command}");
        }
    }

    private static void RunReviewInventory(string root, Dictionary<string, string> options)
    {
        var started = System.Diagnostics.Stopwatch.StartNew();
        bool? material = options.ContainsKey("--include-review-material") ? ReadReviewFlag(options, "--include-review-material") : null;
        ScanProfile? timing = ReadReviewFlag(options, "--timings") ? new() : null;
        TimeSpan scanTime = TimeSpan.Zero;
        string output = RequireOption(options, "--output");
        string? key = options.GetValueOrDefault("--repository-key"), sourceKey = options.GetValueOrDefault("--source-repository-key");
        string? syntaxCache = options.GetValueOrDefault("--syntax-cache");
        var changes = ReadChanges(new Repository(root), options, "files");
        JsonObject result;
        if (options.TryGetValue("--continue-from", out var previous))
        {
            if (changes != null) throw new ArgumentException("Continuation reuses the cached change scope");
            if (syntaxCache != null) throw new ArgumentException("--syntax-cache requires a new scan");
            result = ReviewBundles.ContinueMarkers(root, previous, ReadPositiveNumber(options, "--marker-page"), output, material, key, sourceKey);
        }
        else
        {
            if (options.ContainsKey("--marker-page")) throw new ArgumentException("--marker-page requires --continue-from");
            result = ReviewBundles.CreateInventory(root, output, material ?? false, changes, key, sourceKey, out scanTime, timing, syntaxCache);
        }
        if (timing != null)
            WriteTimings(new() { ["scan"] = timing.Result(), ["native_milliseconds"] = 0,
                ["inventory_milliseconds"] = (started.Elapsed - scanTime).Ticks / TimeSpan.TicksPerMillisecond });
        Write(result, OutputContext.Default.JsonObject);
    }
}
