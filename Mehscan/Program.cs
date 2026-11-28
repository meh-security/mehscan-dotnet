using System.Text.Json.Nodes;
using AstGrep;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Mehscan;

internal static class Program
{
    const string Help = """
        mehscan (.NET 11 port)

        mehscan report (--run DIR [--source-root ROOT] | --project-run FILE) [--responses DIR] [--reviewer NAME] [--allow-partial true|false]
                       [--include-dismissed true|false] [--format json|sarif|markdown|json-sarif] [--output FILE]
        mehscan report --close-receipt FILE [--format json|sarif|markdown|json-sarif] [--output FILE]
                       [--scope-label TEXT] [--project NAME] [--revision REF] [--sarif-category CATEGORY] [--sarif-run-id ID]

        mehscan evaluate prepare|review-prepare [ROOT] [--manifest PATH]
        mehscan evaluate score|review-score [ROOT] [--manifest PATH] --responses PATH
        mehscan benchmark [ROOT] [--manifest PATH] [--include-optional] [--format text|json]
        mehscan scan [ROOT] [--format text|matches|matches-text|evidence|json|candidates|sarif-candidates] [--include-tests] [--jobs N] [--timings]
                     [--changed-from REV | --files-from FILE] [--diff-mode full|impact|files]
                     [--target REV] [--merge-base]
        mehscan state claim --store DIR --stream NAME --inventory DIR --source-root ROOT --attempt-id ID --expected-generation N --operation-key KEY [--retry true]
        mehscan state record --store DIR --stream NAME --inventory DIR --source-root ROOT --run DIR --generation N --owner TOKEN --operation-key KEY
                             [--supersessions FILE] [--reviewer NAME] [--allow-partial true] [--memory-store FILE | --memory-mode temporary]
        mehscan state end --store DIR --stream NAME (--repository-key KEY | --inventory DIR --source-root ROOT) --generation N --owner TOKEN --operation-key KEY --status finished|incomplete|cancelled
                          [--memory-store FILE | --memory-mode temporary]
        mehscan state status|history --store DIR --stream NAME (--repository-key KEY | --inventory DIR)
        mehscan state claim --project-run FILE --attempt-id ID --expected-generation N --operation-key KEY
        mehscan state claim --close-receipt FILE [--policy comprehensive] --attempt-id ID --operation-key KEY
        mehscan state record --project-run FILE --run DIR --claim CLAIM_FILE --operation-key KEY
        mehscan state end --project-run ADMITTED_FILE --claim CLAIM_FILE --status finished|incomplete|cancelled --operation-key KEY
        mehscan state plan (--project-run FILE --claim FILE | --store DIR --stream NAME --inventory DIR --source-root ROOT --generation N --owner TOKEN)
                           --input DRAFT --operation-key KEY [--expected-plan-id ID] [--skill-root DIR] [--provider-contract FILE]
        mehscan state work --project-run FILE --claim CLAIM [--review-ids ID,ID] [--resume-only true] [--assignment ID]
        mehscan state allocate --project-run FILE --claim CLAIM --work-package FILE --worker LABEL --operation-key KEY [--reserve-calls N]
        mehscan state release --project-run FILE --claim CLAIM --assignment ID --operation-key KEY
        mehscan state pending|pending-batch|fact --project-run FILE --claim CLAIM --input FILE --operation-key KEY
        mehscan state plan-template (--inventory DIR --source-root ROOT | --project-run FILE) [--policy value|comprehensive] [--selection all|policy]
                                    [--skill-root DIR] [--provider-contract FILE] [--review-orchestration FILE]
        mehscan state runtime-template --skill-root DIR [--policy value|comprehensive] [--provider-contract FILE] [--review-orchestration FILE]
                                       [--research-rounds N] [--research-queries N] [--research-bytes N] [--timeout SECONDS]
        mehscan memory import-legacy --store FILE --legacy FILE --origin NAME [--legacy-objects FILE]
        mehscan memory legacy-history --store FILE --origin NAME [--assessment ID]
        mehscan memory shared-facts --source-root ROOT --inventory DIR [--store FILE] [--input PAGE]
        mehscan memory knowledge-put --source-root ROOT --inventory DIR --input FILE [--store FILE]
        mehscan memory knowledge-list --source-root ROOT --inventory DIR [--item ID] [--history true] [--store FILE]
        mehscan memory knowledge-withdraw --source-root ROOT --inventory DIR --item ID --author NAME --expected-revision ID [--store FILE]
        mehscan memory location --source-root ROOT --inventory DIR
        mehscan memory compare --source-root ROOT --inventory DIR --stream STREAM --batch ID [--store FILE]
        mehscan memory prepare --source-root ROOT --inventory DIR --state-store STATE --stream NAME --generation N --owner TOKEN --skill-root DIR
        mehscan memory reuse --source-root ROOT --inventory DIR --state-store STATE --stream NAME --owner TOKEN --work-package FILE --skill-root DIR --batch ID --operation-key KEY
        mehscan memory export (--close-receipt FILE | --source-root ROOT --inventory DIR --stream STREAM --batch ID [--store FILE])
        mehscan memory retain --source-root ROOT --inventory DIR --state-store DIR --stream STREAM --generation N [--store FILE]
        mehscan memory assessments --source-root ROOT --inventory DIR --stream STREAM [--store FILE]
        mehscan memory sync stage --replica FILE --remote URL --publisher-label LABEL --close-receipt FILE [--resolution FILE]
        mehscan memory sync stage --replica FILE --remote URL --publisher-label LABEL --source-root ROOT --repository-key KEY --inventory DIR --stream NAME --batch ID [--store FILE] [--resolution FILE]
        mehscan memory sync init|pull|push|status|checkpoint --replica FILE --remote URL --repository-key KEY --source-root ROOT
        mehscan memory sync context --replica FILE --remote URL --repository-key KEY --source-root ROOT --inventory DIR --stream NAME
        mehscan memory snapshot --source-root ROOT --inventory DIR [--store FILE] [--base SNAPSHOT]
        mehscan project prepare ROOT --config FILE --output NEW_DIR [--stream NAME] [--base SNAPSHOT [--base-inventory FINGERPRINT]] [--pull true|false] [--artifact LABEL] [--memory-mode persistent|temporary]
        mehscan project bind --source-root ROOT --inventory DIR --stream NAME [--store DIR] [--memory-store FILE | --memory-mode temporary]
        mehscan project resolve --project-run FILE
        mehscan investigate funnel [ROOT]
        mehscan investigate evidence [ROOT] [--kind KIND] [--capability NAME] [--language LANG] [--path FILE] [--limit N]
        mehscan investigate units [ROOT] [--kind KIND] [--capability NAME] [--language LANG] [--path FILE] [--limit N] [--context-lines N]
        mehscan investigate enclosing [ROOT] --evidence-id ID
        mehscan investigate structural [ROOT] --language LANG --pattern PATTERN [--path FILE] [--limit N]
        mehscan investigate outline [ROOT] --path FILE
        mehscan investigate native-call-sites [ROOT] --callee NAME [--path FILE] [--limit N]
        mehscan investigate enclosing-at [ROOT] --path FILE --line N
        mehscan investigate symbol [ROOT] --name NAME [--path FILE | --path-prefix DIR] [--limit N]
        mehscan investigate references [ROOT] --symbol NAME [--path FILE | --path-prefix DIR] [--limit N] [--summary true|false]
        mehscan investigate rust-advisories [ROOT] --database DIR [--include-informational true|false] [--output FILE]
        mehscan investigate provenance [ROOT] [--inventory DIR] [--path-prefix PATH] [--limit N]
        mehscan investigate paths [ROOT] --name TEXT [--limit N]
        mehscan investigate imports [ROOT] --name NAME [--limit N]
        mehscan investigate source [ROOT] --path FILE --start-line N --end-line N

        mehscan investigate source-review-admit [ROOT] --inventory DIR --input FILE --output NEW_DIR [--source-plan FILE]
        mehscan investigate source-review-check [ROOT] --inventory DIR --input FILE [--source-plan FILE]
        mehscan investigate source-review-plan --close-receipt FILE [--include-supporting-source true|false]
        mehscan investigate source-review-plan [ROOT] --inventory DIR [--review-ids ID,ID] [--include-supporting-source true|false]
        mehscan investigate review-facts [ROOT] --inventory DIR (--notes INPUT --output FILE | --facts FILE) [--contract KEY]
        mehscan investigate review-inventory [ROOT] --output DIR [--changed-from REF | --files-from FILE] [--diff-mode files|impact|full]
        mehscan investigate review-inventory [ROOT] --continue-from DIR --marker-page N --output DIR
        mehscan investigate review-bundles [ROOT] --output DIR [--max-bytes N] [--max-reviews N] [--max-total-reviews N]
        mehscan investigate review-jobs|review-tasks [ROOT] [--context-lines N] [--limit N] [--offset N]
                         [--include-review-material true|false] [--repository-key KEY] [--source-repository-key KEY]
        mehscan investigate review-ledger --inventory DIR --history RUN_ROOT[,RUN_ROOT] --output FILE
        mehscan investigate review-inventory-list --inventory DIR [--ledger FILE] [--selection all|value|deferred|comprehensive|excluded]
                         [--capability NAME] [--cwe CWE] [--path-prefix PATH] [--contract KEY] [--operand-kind KIND]
                         [--group-by contract|implementation] [--offset N] [--limit N]
        mehscan investigate review-card --bundle FILE --review-id ID
        mehscan investigate review-sweep --bundle FILE
        mehscan investigate review-bundle-list --bundle FILE
        mehscan investigate review-bundle-finalize --bundle FILE --draft FILE --journal-dir DIR --source-root ROOT --output FILE
        mehscan investigate review-bundle-summary --run DIR [--responses DIR] [--source-root ROOT] [--allow-partial true|false]
        mehscan investigate review-bundle-triage --bundle FILE --responses FILE [--source-root ROOT] [--summary true|false]
        mehscan investigate review-response-schema --bundle FILE [--output FILE]
        mehscan investigate review-bundle-diff --before DIR --after DIR

        Source queries accept --journal FILE.
        scan --format evidence emits C#, Razor, Web Forms, Java, JavaScript, TypeScript, TSX, Ruby and C/C++ observations, bounded paths and per-file coverage.
        """;

    static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0 || args[0] is "help" or "--help" or "-h")
                Console.WriteLine(Help);
            else if (args is ["version" or "--version" or "-V"])
                Console.WriteLine("mehscan 0.19.0 (C# port)");
            else if (args[0] == "evaluate") Evaluation.Run(args.AsSpan(1));
            else if (args[0] == "benchmark") ScanBenchmark.Run(args.AsSpan(1));
            else if (args[0] == "report" && !args.Skip(1).Any(a => a is "--help" or "-h")) Reporting.ClosedReport.Export(args.AsSpan(1));
            else if (args[0] == "report") Console.WriteLine(Help);
            else Run(args);
            return 0;
        }
        catch (Exception e) when (e is ArgumentException or IOException or InvalidDataException or UnauthorizedAccessException
            or JsonException or HttpRequestException or OperationCanceledException or InsufficientExecutionStackException or Microsoft.Data.Sqlite.SqliteException)
        {
            Console.Error.WriteLine($"error: {e.Message}");
            return 2;
        }
    }

    private static void Run(string[] args)
    {
        bool scan = args[0] == "scan";
        bool project = args[0] is "project" or "memory" or "state";
        string command = scan ? "scan" : project && args.Length >= 2 ? args[0] + "-" + args[1] : args.Length >= 2 && args[0] == "investigate" ? args[1] : "";
        bool sync = command == "memory-sync";
        if (sync)
        {
            if (args.Length == 2 || args[2] is "--help" or "-h" or "help") { Console.WriteLine(Help); return; }
            command += "-" + args[2];
        }
        if ((args[0] == "investigate" || project) && (args.Length == 1 || args[1] is "--help" or "-h" or "help"))
        {
            Console.WriteLine(Help);
            return;
        }
        string? root = null;
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        string[] allowed = command switch
        {
            "scan" => ["--timings", "--format", "--include-tests", "--jobs", "--changed-from", "--files-from", "--diff-mode", "--target", "--merge-base"],
            "source" => ["--path", "--start-line", "--end-line"],
            "source-review-admit" => ["--inventory", "--input", "--source-plan", "--output"],
            "source-review-check" => ["--inventory", "--input", "--source-plan"],
            "source-review-plan" => ["--close-receipt", "--inventory", "--review-ids", "--include-supporting-source"],
            "review-facts" => ["--inventory", "--notes", "--facts", "--output", "--contract"],
            "review-inventory" => ["--changed-from", "--files-from", "--diff-mode", "--target", "--merge-base", "--continue-from", "--marker-page", "--output", "--repository-key", "--source-repository-key", "--include-review-material", "--timings"],
            "state-work" => ["--project-run", "--claim", "--store", "--stream", "--inventory", "--source-root", "--generation", "--owner", "--review-ids", "--resume-only", "--assignment", "--read-completed-assignment", "--skill-root", "--provider-contract", "--memory-mode", "--memory-store"],
            "state-allocate" => ["--project-run", "--claim", "--store", "--stream", "--inventory", "--source-root", "--generation", "--owner", "--work-package", "--worker", "--reserve-calls", "--operation-key", "--skill-root", "--provider-contract", "--memory-mode", "--memory-store"],
            "state-release" => ["--project-run", "--claim","--store", "--stream", "--repository-key", "--generation", "--owner", "--operation-key", "--assignment"],
            "state-pending" or "state-pending-batch" or "state-fact" => ["--project-run", "--claim", "--store", "--stream", "--inventory", "--source-root", "--generation", "--owner", "--input", "--operation-key"],
            "state-plan" => ["--work-package","--project-run", "--claim", "--store", "--stream", "--inventory", "--source-root", "--generation", "--owner", "--input", "--expected-plan-id", "--operation-key", "--skill-root", "--provider-contract", "--memory-mode", "--memory-store"],
            "state-claim" => ["--close-receipt", "--policy","--project-run", "--store", "--stream", "--inventory", "--source-root", "--attempt-id", "--expected-generation", "--operation-key", "--coordination-key", "--retry"],
            "state-record" => ["--work-package", "--assignment", "--skill-root", "--provider-contract", "--review-execution","--project-run", "--claim", "--store", "--stream", "--inventory", "--source-root", "--run", "--generation", "--owner", "--operation-key", "--allow-partial", "--reviewer", "--supersessions", "--memory-mode", "--memory-store"],
            "state-end" => ["--project-run", "--claim", "--store", "--stream", "--repository-key", "--generation", "--owner", "--operation-key", "--status", "--memory-mode", "--memory-store", "--inventory", "--source-root"],
            "state-status" or "state-history" => ["--project-run", "--store", "--stream", "--inventory", "--repository-key"],
            "state-runtime-template" => ReviewBundles.RuntimeOptions,
            "state-plan-template" => [.. ReviewBundles.RuntimeOptions, "--inventory", "--source-root", "--project-run", "--selection"],
            "memory-knowledge-put" => ["--source-root", "--inventory", "--input", "--store"],
            "memory-knowledge-list" => ["--source-root", "--inventory", "--item", "--history", "--store"],
            "memory-knowledge-withdraw" => ["--source-root", "--inventory", "--item", "--author", "--expected-revision", "--store"],
            "memory-import-legacy" => ["--store", "--legacy", "--origin", "--legacy-objects"],
            "memory-legacy-history" => ["--store", "--origin", "--assessment"],
            "memory-shared-facts" => ["--source-root", "--inventory", "--store", "--input"],
            "memory-prepare" => ["--source-root","--inventory","--state-store","--stream","--generation","--owner","--skill-root","--provider-contract","--review-ids","--store","--memory-mode"],
            "memory-reuse" => ["--source-root","--inventory","--state-store","--stream","--owner","--work-package","--skill-root","--provider-contract","--batch","--operation-key","--store"],
            "memory-export" => ["--close-receipt", "--source-root", "--inventory", "--stream", "--batch", "--store"],
            "memory-retain" => ["--source-root", "--inventory", "--stream", "--state-store", "--store", "--generation"],
            "memory-location" => ["--source-root", "--inventory"],
            "memory-compare" => ["--source-root", "--inventory", "--stream", "--store", "--batch"],
            "memory-assessments" => ["--source-root", "--inventory", "--stream", "--store"],
            "memory-sync-stage" => ["--replica", "--remote", "--publisher-label", "--source-root", "--repository-key", "--inventory", "--stream", "--batch", "--store", "--close-receipt", "--resolution"],
            "memory-sync-status" or "memory-sync-push" or "memory-sync-init" or "memory-sync-pull" or "memory-sync-checkpoint" => ["--replica", "--remote", "--repository-key", "--source-root"],
            "memory-sync-context" => ["--replica", "--remote", "--repository-key", "--source-root", "--inventory", "--stream"],
            "memory-snapshot" => ["--source-root", "--inventory", "--store", "--base"],
            "project-prepare" => ["--config", "--output", "--stream", "--base", "--artifact", "--pull", "--base-inventory", "--memory-mode"],
            "project-bind" => ["--source-root", "--inventory", "--stream", "--store", "--memory-store", "--memory-mode"],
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
        bool supportsJournal = !scan && !project && command is not ("rust-advisories" or "funnel" or "source-review-plan" or "source-review-check" or "source-review-admit") && !command.StartsWith("review-", StringComparison.Ordinal);
        for (int i = scan ? 1 : sync ? 3 : 2; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg is "--help" or "-h") { Console.WriteLine(Help); return; }
            if (!arg.StartsWith('-') && root == null) { root = arg; continue; }
            if (!allowed.Contains(arg) && !(supportsJournal && arg == "--journal")) throw new ArgumentException($"Unexpected argument {arg}");
            if (arg is "--include-tests" or "--merge-base" || scan && arg == "--timings") options.Add(arg, "true");
            else if (++i < args.Length) options.Add(arg, args[i]);
            else throw new ArgumentException($"Missing value for {arg}");
        }
        string Required(string name) => options.TryGetValue(name, out string? value) ? value : throw new ArgumentException($"Expected {name}");
        int Number(string name, int? fallback = null) => !options.ContainsKey(name) && fallback.HasValue ? fallback.Value :
            int.TryParse(Required(name), out int n) && n > 0 ? n : throw new ArgumentException($"Expected a positive integer for {name}");

        root ??= ".";
        QueryJournal? journal = options.Remove("--journal", out var journalPath) ? new(journalPath, command, root, options) : null;

        void Emit<T>(Func<T> query, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> info)
        {
            T value;
            try { value = query(); }
            catch (Exception e) when (journal != null)
            {
                journal.Append(null, e.Message);
                throw;
            }
            journal?.Append(JsonSerializer.SerializeToElement(value, info), null);
            Write(value, info);
        }

        if (command is "source-review-check" or "source-review-admit")
        {
            Write(ReviewBundles.SourceCheck(root, Required("--inventory"), Required("--input"), options.GetValueOrDefault("--source-plan"),
                command == "source-review-admit" ? Required("--output") : null), OutputContext.Default.JsonObject);
            return;
        }
        if (command == "source-review-plan")
        {
            if (options.TryGetValue("--close-receipt", out var close))
            {
                if (root != "." || options.ContainsKey("--inventory") || options.ContainsKey("--review-ids")) throw new ArgumentException("--close-receipt supplies the inventory, source root and review selection");
                Write(ReviewBundles.SourcePlanFromClose(close, ReviewFlag("--include-supporting-source")), OutputContext.Default.JsonObject);
                return;
            }
            string[] ids = (options.GetValueOrDefault("--review-ids") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries);
            Write(ReviewBundles.SourcePlan(root, Required("--inventory"), ids, ReviewFlag("--include-supporting-source")), OutputContext.Default.JsonObject);
            return;
        }
        int Setting(string flag, int fallback) => !options.TryGetValue(flag, out var value) ? fallback :
                int.TryParse(value, System.Globalization.NumberStyles.None, null, out int result) ? result : throw new ArgumentException($"Expected a nonnegative integer for {flag}");
        if (command == "review-bundles")
        {
            Write(ReviewBundles.BuildRun(root, Required("--output"), Setting("--context-lines", 8), ReviewFlag("--include-review-material"),
                Setting("--max-bytes", 512 * 1024), Setting("--max-reviews", 20), options.ContainsKey("--max-total-reviews") ? Number("--max-total-reviews") : null, options, ReviewFlag("--timings")), OutputContext.Default.JsonObject);
            return;
        }
        if (command is "review-jobs" or "review-tasks")
        {
            Write(ReviewBundles.BuildJobs(root, Setting("--limit", 100), Setting("--offset", 0), Setting("--context-lines", 8),
                ReviewFlag("--include-review-material"), options.GetValueOrDefault("--repository-key"), options.GetValueOrDefault("--source-repository-key"),
                command == "review-tasks"), OutputContext.Default.JsonObject);
            return;
        }
        if (command == "review-facts")
        {
            Write(ReviewBundles.ReviewFacts(Required("--inventory"), root, options.GetValueOrDefault("--notes"), options.GetValueOrDefault("--facts"),
                options.GetValueOrDefault("--output"), options.GetValueOrDefault("--contract")), OutputContext.Default.JsonObject);
            return;
        }
        if (command is "state-work" or "state-allocate" or "state-release" or "state-pending" or "state-pending-batch" or "state-fact" or "state-plan" or "state-claim" or "state-record" or "state-end" or "state-history" or "state-status")
        {
            if (root != ".") throw new ArgumentException("State operations accept named options only");
            Write(ReviewBundles.StateCommand(command, options), OutputContext.Default.JsonObject);
            return;
        }
        if (command is "state-plan-template" or "state-runtime-template")
        {
            Write(ReviewBundles.StateTemplate(command, options), OutputContext.Default.JsonObject);
            return;
        }
        if (command is "memory-knowledge-put" or "memory-knowledge-list" or "memory-knowledge-withdraw")
        {
            if (root != ".") throw new ArgumentException("Knowledge operations accept named options only");
            Write(ReviewBundles.KnowledgeOperation(command, Required("--source-root"), Required("--inventory"), options.GetValueOrDefault("--store"),
                command == "memory-knowledge-put" ? Required("--input") : null, command == "memory-knowledge-withdraw" ? Required("--item") : options.GetValueOrDefault("--item"),
                options.GetValueOrDefault("--author"), command == "memory-knowledge-withdraw" ? Required("--expected-revision") : null, ReviewFlag("--history")), OutputContext.Default.JsonObject);
            return;
        }
        if (command is "memory-import-legacy" or "memory-legacy-history")
        {
            if (root != ".") throw new ArgumentException("Legacy memory operations accept named options only");
            Write(ReviewBundles.LegacyMemory.Run(Required("--store"), Required("--origin"),
                command == "memory-import-legacy" ? Required("--legacy") : null, options.GetValueOrDefault("--legacy-objects"),
                options.GetValueOrDefault("--assessment")), OutputContext.Default.JsonObject);
            return;
        }
        if (command == "memory-shared-facts")
        {
            if (root != ".") throw new ArgumentException("Memory operations accept named options only");
            Write(ReviewBundles.SharedFacts(Required("--source-root"), Required("--inventory"), options.GetValueOrDefault("--store"), options.GetValueOrDefault("--input")), OutputContext.Default.JsonObject);
            return;
        }
        if (sync)
        {
            if (root != ".") throw new ArgumentException("Memory sync accepts named options only");
            if (command == "memory-sync-stage")
            {
                Write(ReviewBundles.StagePublication(Required("--replica"), Required("--remote"), Required("--publisher-label"), options), OutputContext.Default.JsonObject);
                return;
            }
            if (command == "memory-sync-checkpoint")
            {
                Write(ReviewBundles.CheckpointReplica(Required("--source-root"), Required("--replica"), Required("--remote"), Required("--repository-key")), OutputContext.Default.JsonObject);
                return;
            }
            if (command is "memory-sync-init" or "memory-sync-pull")
            {
                Write(ReviewBundles.RefreshReplica(Required("--source-root"), Required("--replica"), Required("--remote"), Required("--repository-key"),
                    command == "memory-sync-init"), OutputContext.Default.JsonObject);
                return;
            }
            if (command == "memory-sync-push")
            {
                Write(ReviewBundles.PushPublications(Required("--source-root"), Required("--replica"), Required("--remote"), Required("--repository-key")), OutputContext.Default.JsonObject);
                return;
            }
            bool context = command == "memory-sync-context";
            Write(ReviewBundles.InspectReplica(Required("--source-root"), Required("--replica"), Required("--remote"),
                Required("--repository-key"), context ? Required("--inventory") : null, context ? Required("--stream") : null), OutputContext.Default.JsonObject);
            return;
        }
        if (command is "memory-prepare" or "memory-reuse")
        {
            if (root != ".") throw new ArgumentException("Memory operations accept named options only");
            Write(ReviewBundles.PrepareMemory(command == "memory-prepare", options), OutputContext.Default.JsonObject);
            return;
        }
        if (command is "memory-snapshot" or "memory-location" or "memory-assessments" or "memory-compare" or "memory-retain" or "memory-export")
        {
            if (root != ".") throw new ArgumentException("Memory operations accept named options only");
            if (command == "memory-export" && options.TryGetValue("--close-receipt", out var close))
            {
                if (options.Count != 1) throw new ArgumentException("The close receipt supplies all memory export inputs");
                Write(ReviewBundles.ExportClosedMemory(close), OutputContext.Default.JsonObject);
                return;
            }
            ReviewBundles.RetentionRequest? retention = null;
            if (command == "memory-retain")
            {
                if (!ulong.TryParse(Required("--generation"), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var generation))
                    throw new ArgumentException("Invalid generation");
                retention = new(Required("--state-store"), generation);
            }
            Write(ReviewBundles.MemoryOperation(command, Required("--source-root"), Required("--inventory"), options.GetValueOrDefault("--store"),
                options.GetValueOrDefault("--base"), command is "memory-assessments" or "memory-compare" or "memory-retain" or "memory-export" ? Required("--stream") : null,
                command is "memory-compare" or "memory-export" ? Required("--batch") : null, retention), OutputContext.Default.JsonObject);
            return;
        }
        if (command == "project-prepare")
        {
            Write(ReviewBundles.PrepareProject(root, Required("--config"), Required("--output"), options.GetValueOrDefault("--stream"),
                options.GetValueOrDefault("--base"), options.GetValueOrDefault("--artifact"), options.GetValueOrDefault("--memory-mode"), ReviewFlag("--pull"), options.GetValueOrDefault("--base-inventory")), OutputContext.Default.JsonObject);
            return;
        }
        if (command == "project-resolve")
        {
            Write(Reporting.ProjectReceipt.Resolve(Required("--project-run")), OutputContext.Default.JsonObject);
            return;
        }
        if (command == "project-bind")
        {
            Write(ReviewBundles.BindProject(Required("--source-root"), Required("--inventory"), Required("--stream"), options.GetValueOrDefault("--store"),
                options.GetValueOrDefault("--memory-store"), options.GetValueOrDefault("--memory-mode")), OutputContext.Default.JsonObject);
            return;
        }
        if (command == "review-inventory")
        {
            var started = System.Diagnostics.Stopwatch.StartNew();
            bool? material = options.ContainsKey("--include-review-material") ? ReviewFlag("--include-review-material") : null;
            ScanProfile? timing = ReviewFlag("--timings") ? new() : null;
            TimeSpan scanTime = TimeSpan.Zero;
            string output = Required("--output");
            string? key = options.GetValueOrDefault("--repository-key"), sourceKey = options.GetValueOrDefault("--source-repository-key");
            var changes = ChangeRequest.Read(new Repository(root), options, "files");
            JsonObject result;
            if (options.TryGetValue("--continue-from", out var previous))
            {
                if (changes != null) throw new ArgumentException("Continuation reuses the cached change scope");
                result = ReviewBundles.ContinueMarkers(root, previous, Number("--marker-page"), output, material, key, sourceKey);
            }
            else
            {
                if (options.ContainsKey("--marker-page")) throw new ArgumentException("--marker-page requires --continue-from");
                result = ReviewBundles.CreateInventory(root, output, material ?? false, changes, key, sourceKey, out scanTime, timing);
            }
            if (timing != null)
                ScanProfile.Write(new() { ["scan"] = timing.Result(), ["native_milliseconds"] = 0,
                    ["inventory_milliseconds"] = (started.Elapsed - scanTime).Ticks / TimeSpan.TicksPerMillisecond });
            Write(result, OutputContext.Default.JsonObject);
            return;
        }
        if (command == "review-ledger")
        {
            Write(ReviewBundles.BuildLedger(Required("--inventory"), Required("--history"), Required("--output")), OutputContext.Default.JsonObject);
            return;
        }
        if (command == "review-inventory-list")
        {
            Write(ReviewBundles.InventoryList(Required("--inventory"), options), OutputContext.Default.JsonObject);
            return;
        }
        if (command is "review-sweep" or "review-card")
        {
            var view = ReviewBundles.View(Required("--bundle"), command == "review-card" ? Required("--review-id") : null);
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
        bool ReviewFlag(string name) => options.GetValueOrDefault(name)?.ToLowerInvariant() switch
        {
            null or "false" or "no" or "0" => false, "true" or "yes" or "1" => true, _ => throw new ArgumentException($"Expected true or false for {name}")
        };
        if (command == "review-bundle-summary")
        {
            Write(ReviewBundles.Summary(Required("--run"), options.GetValueOrDefault("--responses"), options.GetValueOrDefault("--source-root"),
                ReviewFlag("--allow-partial")), OutputContext.Default.JsonObject);
            return;
        }
        if (command == "review-bundle-finalize")
        {
            ReviewBundles.FinalizeDraft(Required("--bundle"), Required("--draft"), Required("--journal-dir"), Required("--source-root"), Required("--output"));
            return;
        }
        if (command == "review-bundle-triage")
        {
            Write(ReviewBundles.Triage(Required("--bundle"), Required("--responses"), options.GetValueOrDefault("--source-root"),
                ReviewFlag("--summary")), OutputContext.Default.JsonObject);
            return;
        }
        if (command == "review-bundle-list")
        {
            Write(ReviewBundles.List(Required("--bundle")), OutputContext.Default.BundleList);
            return;
        }
        if (command == "review-bundle-diff")
        {
            Write(ReviewBundles.Diff(Required("--before"), Required("--after")), OutputContext.Default.BundleDiff);
            return;
        }
        if (command == "review-response-schema")
        {
            WriteResult(ReviewBundles.ResponseSchema(Required("--bundle")), OutputContext.Default.JsonObject, options.GetValueOrDefault("--output"));
            return;
        }
        var repo = new Repository(root);
        if (scan)
        {
            var format = options.GetValueOrDefault("--format", "text");
            if (format is not ("text" or "matches" or "matches-text" or "evidence" or "json" or "candidates" or "sarif" or "sarif-candidates")) throw new ArgumentException("Unknown scan format: " + format);
            bool includeTests = options.ContainsKey("--include-tests");
            int jobs = Number("--jobs", Math.Min(32, Environment.ProcessorCount));
            ScanProfile? profile = options.ContainsKey("--timings") ? new() : null;
            var changes = ChangeRequest.Read(repo, options);
            if (format is "text" or "json" or "candidates" or "sarif" or "sarif-candidates")
            {
                var report = ScanReport.Read(repo, includeTests, jobs, changes, profile);
                if (format == "text") ScanReport.WriteSummary(report, Console.Out);
                else
                {
                    if (format != "json") report = ScanCandidates.Build(report);
                    if (format is "sarif" or "sarif-candidates") report = Reporting.CandidateSarif.Build(report);
                    using (profile?.Measure("report_serialization")) Write(report, OutputContext.Default.JsonObject);
                }
                if (profile != null) ScanProfile.Write(profile.Result());
                return;
            }
            if (format == "evidence")
            {
                var report = Scanner.Evidence(repo, includeTests, jobs, changes, profile);
                if (profile != null) ScanProfile.Write(profile.Result());
                Write(report, OutputContext.Default.EvidenceReport);
                return;
            }
            var result = Scanner.Run(repo, includeTests, jobs, changes, profile);
            if (profile != null) ScanProfile.Write(profile.Result());
            if (format == "matches") Write(result, OutputContext.Default.MatchReport);
            else
            {
                if (result.ImpactScope is {} scope)
                    Console.WriteLine($"{scope.Strategy} ({scope.ChangedFiles.Length} changed paths, {scope.IncludedFileCount} selected files, result policy {scope.ResultPolicy})");
                foreach (var file in result.Files)
                {
                    if (file.Status != "scanned") Console.WriteLine($"{file.Path}: {file.Status} {file.Detail}".TrimEnd());
                    foreach (var match in file.Matches)
                        Console.WriteLine($"{file.Path}:{match.Location.Start.Line}:{match.Location.Start.Column} {match.RuleId}");
                }
                Console.WriteLine($"{result.Files.Sum(f => f.Matches.Count)} declarative pattern matches across {result.Files.Length} selected files");
            }
        }
        else if (command is "units" or "evidence")
        {
            Emit(() =>
            {
                var filter = ScanInvestigation.Filter(options, options.TryGetValue("--language", out var lang) ? ParseLanguage(lang).ToString().ToLowerInvariant() : null);
                var index = new ScanInvestigation(repo);
                if (command == "evidence") return index.Evidence(filter, Number("--limit", 200));
                int context = options.TryGetValue("--context-lines", out var value) ? int.TryParse(value, out int n) ? n : -1 : 20;
                return index.Units(filter, Number("--limit", 25), context);
            }, OutputContext.Default.JsonObject);
        }
        else if (command == "enclosing")
            Emit(() => new ScanInvestigation(repo).EnclosingById(Required("--evidence-id")), OutputContext.Default.QueryEnclosing);
        else if (command == "funnel")
            Write(new ScanInvestigation(repo).Funnel(), OutputContext.Default.JsonObject);
        else if (command == "rust-advisories")
        {
            if (!bool.TryParse(options.GetValueOrDefault("--include-informational", "true"), out bool include))
                throw new ArgumentException("--include-informational requires true or false");
            var result = Advisories.Inspect(repo.Root, Required("--database"), include);
            WriteResult(result, OutputContext.Default.AdvisoryReport, options.GetValueOrDefault("--output"));
        }
        else if (command == "native-call-sites")
            Emit(() => NativeCallSites.Find(repo, Required("--callee"), options.GetValueOrDefault("--path"), Number("--limit", 200)),
                OutputContext.Default.QueryNativeCallResults);
        else if (command == "provenance")
            Emit(() => CodeProvenance.Inspect(repo, options.GetValueOrDefault("--path-prefix"), Number("--limit", 200),
                options.GetValueOrDefault("--inventory")), OutputContext.Default.ProvenanceReport);
        else if (command == "paths")
            Emit(() => TextQueries.Paths(repo, Required("--name"), Number("--limit", 200)), OutputContext.Default.QueryListString);
        else if (command == "references")
        {
            if (!bool.TryParse(options.GetValueOrDefault("--summary", "false"), out bool summary))
                throw new ArgumentException("--summary requires true or false");
            Query<List<SourceMatch>> Find() => TextQueries.References(repo, Required("--symbol"), options.GetValueOrDefault("--path"),
                options.GetValueOrDefault("--path-prefix"), Number("--limit", 20));
            if (summary) Emit(() => TextQueries.Summarize(Find()), OutputContext.Default.QueryListReferenceGroup);
            else Emit(Find, OutputContext.Default.QueryListSourceMatch);
        }
        else if (command == "outline")
            Emit(() => Symbols.File(repo, Required("--path")), OutputContext.Default.QueryFileOutline);
        else if (command == "enclosing-at")
            Emit(() => Symbols.At(repo, Required("--path"), Number("--line")), OutputContext.Default.QueryEnclosing);
        else if (command is "imports" or "symbol")
            Emit(() => Symbols.Find(repo, Required("--name"), options.GetValueOrDefault("--path"), options.GetValueOrDefault("--path-prefix"),
                Number("--limit", 200), command == "imports"), OutputContext.Default.QueryListSymbol);
        else if (args[1] == "source")
            Emit(() => Queries.Source(repo, Required("--path"), Number("--start-line"), Number("--end-line")), OutputContext.Default.QuerySourceMatch);
        else
            Emit(() => Queries.Structural(repo, options.GetValueOrDefault("--path"), ParseLanguage(Required("--language")),
                Required("--pattern"), Number("--limit", 200)), OutputContext.Default.QueryListSourceMatch);
    }

    internal static void WriteResult<T>(T value, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> info, string? path)
    {
        if (path == null) Write(value, info);
        else File.WriteAllBytes(path, JsonSerializer.SerializeToUtf8Bytes(value, info));
    }

    private static void Write<T>(T value, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> info)
    {
        using var stdout = Console.OpenStandardOutput();
        JsonSerializer.Serialize(stdout, value, info);
        stdout.WriteByte((byte)'\n');
    }

    private static Language ParseLanguage(string value) => value.ToLowerInvariant() switch
    {
        "c" => Language.C, "cpp" or "c++" => Language.Cpp, "cs" or "c#" or "csharp" => Language.Csharp,
        "java" => Language.Java, "kt" or "kts" or "kotlin" => Language.Kotlin,
        "js" or "javascript" => Language.Javascript, "ts" or "typescript" => Language.Typescript,
        "tsx" => Language.Tsx, "py" or "python" => Language.Python, "php" => Language.Php,
        "go" or "golang" => Language.Go, "rs" or "rust" => Language.Rust, "rb" or "ruby" => Language.Ruby,
        _ => throw new ArgumentException($"Unsupported language '{value}'")
    };
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull, WriteIndented = true)]
[JsonSerializable(typeof(Query<List<SourceMatch>>))]
[JsonSerializable(typeof(Query<SourceMatch>))]
[JsonSerializable(typeof(MatchReport))]
[JsonSerializable(typeof(ProvenanceReport))]
[JsonSerializable(typeof(AdvisoryReport))]
[JsonSerializable(typeof(BundleList))]
[JsonSerializable(typeof(BundleDiff))]
[JsonSerializable(typeof(System.Text.Json.Nodes.JsonObject))]
[JsonSerializable(typeof(Query<NativeCallResults>))]
[JsonSerializable(typeof(EvidenceReport))]
[JsonSerializable(typeof(CompilationCommand[]))]
[JsonSerializable(typeof(Query<List<string>>))]
[JsonSerializable(typeof(Query<List<ReferenceGroup>>))]
[JsonSerializable(typeof(Query<FileOutline>))]
[JsonSerializable(typeof(Query<Enclosing>))]
[JsonSerializable(typeof(Query<List<Symbol>>))]
internal partial class OutputContext : JsonSerializerContext;
