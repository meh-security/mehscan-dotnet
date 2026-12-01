using System.Text.Json.Nodes;
using AstGrep;
using System.Text.Json;

namespace Mehscan;

internal static partial class Program
{
    static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0 || args[0] is "help" or "--help" or "-h")
                Console.WriteLine(Help);
            else if (args is ["version" or "--version" or "-V"])
                Console.WriteLine("mehscan 0.19.0 (C# port)");
            else if (args is ["catalog", "explain", var id] && id is not ("-h" or "--help"))
                Write(RuleCatalog.Explain(id), OutputContext.Default.JsonObject);
            else if (args[0] == "catalog" && (args.Length == 1 || args[^1] is "--help" or "-h"))
                Console.WriteLine("mehscan catalog explain RULE_OR_RELATION_ID");
            else if (args[0] == "catalog") throw new ArgumentException("Expected catalog explain RULE_OR_RELATION_ID");
            else if (args[0] == "evaluate") Evaluate(args.AsSpan(1));
            else if (args[0] == "benchmark") Benchmark(args.AsSpan(1));
            else if (args[0] == "report" && !args.Skip(1).Any(a => a is "--help" or "-h")) Report(args.AsSpan(1));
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
        string[] allowed = AllowedOptions(command);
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
                Setting("--max-bytes", 512 * 1024), Setting("--max-reviews", 20), options.ContainsKey("--max-total-reviews") ? Number("--max-total-reviews") : null,
                ReadBundleOptions(options), ReviewFlag("--timings") ? Console.Error : null), OutputContext.Default.JsonObject);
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
                options.GetValueOrDefault("--output"), options.GetValueOrDefault("--contract"), options.GetValueOrDefault("--runtime")), OutputContext.Default.JsonObject);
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
                if (options.Keys.Any(key => key is not ("--close-receipt" or "--source-root")))
                    throw new ArgumentException("The close receipt supplies the inventory, stream, store and batch");
                Write(ReviewBundles.ExportClosedMemory(close, options.GetValueOrDefault("--source-root")), OutputContext.Default.JsonObject);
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
            var changes = ReadChanges(new Repository(root), options, "files");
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
                WriteTimings(new() { ["scan"] = timing.Result(), ["native_milliseconds"] = 0,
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
            Write(ReviewBundles.InventoryList(Required("--inventory"), ReadInventoryQuery(options)), OutputContext.Default.JsonObject);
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
            var changes = ReadChanges(repo, options, "full");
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
                if (profile != null) WriteTimings(profile.Result());
                return;
            }
            if (format == "evidence")
            {
                var report = Scanner.Evidence(repo, includeTests, jobs, changes, profile);
                if (profile != null) WriteTimings(profile.Result());
                Write(report, OutputContext.Default.EvidenceReport);
                return;
            }
            var result = Scanner.Run(repo, includeTests, jobs, changes, profile);
            if (profile != null) WriteTimings(profile.Result());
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
                var filter = ScanInvestigation.Filter(options.TryGetValue("--language", out var lang) ? ParseLanguage(lang).ToString().ToLowerInvariant() : null,
                    options.GetValueOrDefault("--kind"), options.GetValueOrDefault("--capability"), options.GetValueOrDefault("--path"));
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
        else if (command == "import-targets")
            Emit(() => new JavaScriptNavigation(repo).ImportTargets(Required("--path")), OutputContext.Default.QueryListImportTarget);
        else if (command == "export-target")
            Emit(() => new JavaScriptNavigation(repo).ExportTarget(Required("--path"), Required("--name")), OutputContext.Default.QueryJsonObject);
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
