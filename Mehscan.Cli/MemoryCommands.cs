using System.Globalization;

namespace Mehscan;

internal static partial class Program
{
    private static void RunMemory(string command, string root, Dictionary<string, string> options)
    {
        switch (command)
        {
            case "memory-knowledge-put" or "memory-knowledge-list" or "memory-knowledge-withdraw":
                if (root != ".") throw new ArgumentException("Knowledge operations accept named options only");
                Write(ReviewBundles.KnowledgeOperation(command, RequireOption(options, "--source-root"), RequireOption(options, "--inventory"), options.GetValueOrDefault("--store"),
                    command == "memory-knowledge-put" ? RequireOption(options, "--input") : null, command == "memory-knowledge-withdraw" ? RequireOption(options, "--item") : options.GetValueOrDefault("--item"),
                    options.GetValueOrDefault("--author"), command == "memory-knowledge-withdraw" ? RequireOption(options, "--expected-revision") : null, ReadReviewFlag(options, "--history")), OutputContext.Default.JsonObject);
                return;

            case "memory-import-legacy" or "memory-legacy-history":
                if (root != ".") throw new ArgumentException("Legacy memory operations accept named options only");
                Write(ReviewBundles.LegacyMemory.Run(RequireOption(options, "--store"), RequireOption(options, "--origin"),
                    command == "memory-import-legacy" ? RequireOption(options, "--legacy") : null, options.GetValueOrDefault("--legacy-objects"),
                    options.GetValueOrDefault("--assessment")), OutputContext.Default.JsonObject);
                return;

            case "memory-lead-import" or "memory-lead-list":
                if (root != ".") throw new ArgumentException("Lead operations accept named options only");
                Write(ReviewBundles.LeadOperation(RequireOption(options, "--source-root"), RequireOption(options, "--inventory"),
                    options.GetValueOrDefault("--store"), command == "memory-lead-import" ? RequireOption(options, "--sarif") : null,
                    options.GetValueOrDefault("--artifact")), OutputContext.Default.JsonObject);
                return;

            case "memory-model-import" or "memory-model-list":
                if (root != ".") throw new ArgumentException("Threat model operations accept named options only");
                Write(ReviewBundles.ThreatModelOperation(RequireOption(options, "--source-root"), RequireOption(options, "--inventory"),
                    options.GetValueOrDefault("--store"), command == "memory-model-import" ? RequireOption(options, "--input") : null,
                    options.GetValueOrDefault("--model"), options.GetValueOrDefault("--revision")), OutputContext.Default.JsonObject);
                return;

            case "memory-model-work" or "memory-model-decide":
                if (root != ".") throw new ArgumentException("Model work accepts named options only");
                Write(ReviewBundles.ModelWork(RequireOption(options, "--project-run"), options.GetValueOrDefault("--model"),
                    command == "memory-model-decide" ? RequireOption(options, "--input") : null, ReadReviewFlag(options, "--history")), OutputContext.Default.JsonObject);
                return;

            case "memory-model-delta":
                if (root != ".") throw new ArgumentException("Model delta accepts named options only");
                Write(ReviewBundles.ModelDelta(RequireOption(options, "--project-run"), options.GetValueOrDefault("--baseline")), OutputContext.Default.JsonObject);
                return;

            case "memory-review-delta":
                if (root != ".") throw new ArgumentException("Review delta accepts named options only");
                if (options.TryGetValue("--close-receipt", out var baselineClose))
                {
                    if (options.Count != 1) throw new ArgumentException("Use a finished close receipt to capture a native delta baseline");
                    Write(ReviewBundles.NativeDeltaBaseline(baselineClose), OutputContext.Default.JsonObject);
                }
                else Write(ReviewBundles.NativeDelta(RequireOption(options, "--project-run"), RequireOption(options, "--baseline")), OutputContext.Default.JsonObject);
                return;

            case "memory-case-export" or "memory-case-restore" or "memory-case-history" or "memory-case-open":
                if (root != ".") throw new ArgumentException("Portable cases accept named options only");
                Write(ReviewBundles.PortableCase(command, RequireOption(options, "--project-run"), command switch
                {
                    "memory-case-export" or "memory-case-open" => RequireOption(options, "--output"),
                    "memory-case-restore" => RequireOption(options, "--input"),
                    _ => null
                }), OutputContext.Default.JsonObject);
                return;

            case "memory-lead-match":
                if (root != ".") throw new ArgumentException("Lead matching accepts named options only");
                Write(ReviewBundles.LeadMatch(RequireOption(options, "--project-run"), RequireOption(options, "--artifact"),
                    options.GetValueOrDefault("--input"), options.GetValueOrDefault("--output")), OutputContext.Default.JsonObject);
                return;

            case "memory-detection-feedback":
                if (root != ".") throw new ArgumentException("Detection feedback accepts named options only");
                Write(ReviewBundles.DetectionFeedback(RequireOption(options, "--project-run"), options.GetValueOrDefault("--input")), OutputContext.Default.JsonObject);
                return;

            case "memory-lead-propose":
                if (root != ".") throw new ArgumentException("Lead proposals accept named options only");
                Write(ReviewBundles.LeadMatch(RequireOption(options, "--project-run"), RequireOption(options, "--artifact"), null, null,
                    new(RequireOption(options, "--origin"), options.GetValueOrDefault("--packet"), options.GetValueOrDefault("--input"),
                        options.GetValueOrDefault("--model"), options.GetValueOrDefault("--threat-model"))), OutputContext.Default.JsonObject);
                return;

            case "memory-shared-facts":
                if (root != ".") throw new ArgumentException("Memory operations accept named options only");
                Write(ReviewBundles.SharedFacts(RequireOption(options, "--source-root"), RequireOption(options, "--inventory"), options.GetValueOrDefault("--store"), options.GetValueOrDefault("--input")), OutputContext.Default.JsonObject);
                return;

            case "memory-prepare" or "memory-reuse":
                if (root != ".") throw new ArgumentException("Memory operations accept named options only");
                Write(ReviewBundles.PrepareMemory(command == "memory-prepare", options), OutputContext.Default.JsonObject);
                return;

            case "memory-snapshot" or "memory-location" or "memory-assessments" or "memory-compare" or "memory-retain" or "memory-export":
            {
                if (root != ".") throw new ArgumentException("Memory operations accept named options only");
                if (command == "memory-export" && options.TryGetValue("--close-receipt", out var close))
                {
                    if (options.Keys.Any(key => key is not ("--close-receipt" or "--source-root")))
                        throw new ArgumentException("The close receipt supplies the inventory, stream, store and batch");
                    Write(ReviewBundles.ExportClosedMemory(close, options.GetValueOrDefault("--source-root")), OutputContext.Default.JsonObject);
                    return;
                }
                ReviewBundles.RetentionRequest? retention = null;
                if (command == "memory-retain")
                {
                    if (!ulong.TryParse(RequireOption(options, "--generation"), NumberStyles.None, CultureInfo.InvariantCulture, out var generation))
                        throw new ArgumentException("Invalid generation");
                    retention = new(RequireOption(options, "--state-store"), generation);
                }
                Write(ReviewBundles.MemoryOperation(command, RequireOption(options, "--source-root"), RequireOption(options, "--inventory"), options.GetValueOrDefault("--store"),
                    options.GetValueOrDefault("--base"), command is "memory-assessments" or "memory-compare" or "memory-retain" or "memory-export" ? RequireOption(options, "--stream") : null,
                    command is "memory-compare" or "memory-export" ? RequireOption(options, "--batch") : null, retention), OutputContext.Default.JsonObject);
                return;
            }
            default:
                throw new InvalidOperationException($"Unexpected command: {command}");
        }
    }

    private static void RunMemorySync(string command, string root, Dictionary<string, string> options)
    {
        if (root != ".") throw new ArgumentException("Memory sync accepts named options only");
        switch (command)
        {
            case "memory-sync-stage":
                Write(ReviewBundles.StagePublication(RequireOption(options, "--replica"), RequireOption(options, "--remote"),
                    RequireOption(options, "--publisher-label"), options), OutputContext.Default.JsonObject);
                return;
            case "memory-sync-checkpoint":
                Write(ReviewBundles.CheckpointReplica(RequireOption(options, "--source-root"), RequireOption(options, "--replica"),
                    RequireOption(options, "--remote"), RequireOption(options, "--repository-key")), OutputContext.Default.JsonObject);
                return;
            case "memory-sync-init" or "memory-sync-pull":
                Write(ReviewBundles.RefreshReplica(RequireOption(options, "--source-root"), RequireOption(options, "--replica"),
                    RequireOption(options, "--remote"), RequireOption(options, "--repository-key"), command == "memory-sync-init"), OutputContext.Default.JsonObject);
                return;
            case "memory-sync-push":
                Write(ReviewBundles.PushPublications(RequireOption(options, "--source-root"), RequireOption(options, "--replica"),
                    RequireOption(options, "--remote"), RequireOption(options, "--repository-key")), OutputContext.Default.JsonObject);
                return;
            case "memory-sync-status" or "memory-sync-context":
                bool context = command == "memory-sync-context";
                Write(ReviewBundles.InspectReplica(RequireOption(options, "--source-root"), RequireOption(options, "--replica"),
                    RequireOption(options, "--remote"), RequireOption(options, "--repository-key"),
                    context ? RequireOption(options, "--inventory") : null, context ? RequireOption(options, "--stream") : null), OutputContext.Default.JsonObject);
                return;
            default:
                throw new InvalidOperationException($"Unexpected command: {command}");
        }
    }
}
