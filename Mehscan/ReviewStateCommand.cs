using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static JsonObject StateCommand(string command, Dictionary<string, string> options)
    {
        string Need(string name) => options.GetValueOrDefault(name) ?? throw new ArgumentException($"Expected {name}");
        ulong Count(string name) => ulong.TryParse(Need(name), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : throw new ArgumentException($"Invalid {name}");
        bool Switch(string name) => options.GetValueOrDefault(name) switch { null or "false" => false, "true" => true, _ => throw new ArgumentException($"Invalid {name}") };
        string? projectPath = options.GetValueOrDefault("--project-run");
        var project = projectPath == null ? null : SupplyProjectOptions(command, options, projectPath);
        string? memory = options.GetValueOrDefault("--memory-store"), mode = options.GetValueOrDefault("--memory-mode");
        bool temporary = TemporaryMemory(mode, memory);
        string name = Need("--stream"), store = Path.GetFullPath(Need("--store"));
        string? inventory = options.GetValueOrDefault("--inventory"), root = options.GetValueOrDefault("--source-root"), repository = options.GetValueOrDefault("--repository-key");
        if (command is "state-status" or "state-history")
            Require((inventory == null) != (repository == null), "Status and history require exactly one inventory or repository key");
        bool retention = command == "state-end" && root != null && inventory != null && !temporary;
        if (command == "state-end" && ((root == null) != (inventory == null) || root == null && (mode == "persistent" || memory != null)))
            throw new ArgumentException("Persistent retention requires a source root and inventory");
        if (root != null) { root = BoundRoot(root); ProjectReceipt.Outside(root, store); }
        JsonObject? cache = null, binding = null;
        if (command is "state-claim" or "state-record" or "state-plan")
        {
            inventory = Need("--inventory");
            root ??= BoundRoot(Need("--source-root"));
            cache = BoundProjectInventory(root, inventory, out var input);
            var catalog = cache["identity_catalog"]!;
            repository = Str(catalog["repository"]!["repository_key"]);
            binding = new() { ["repository"] = Copy(catalog["repository"]), ["assessment_context"] = Copy(catalog["assessment_context"]),
                ["source_fingerprint"] = Copy(catalog["source_fingerprint"]), ["inventory_input_fingerprint"] = input, ["impact_scope"] = Copy(cache["scan"]!["impact_scope"]) };
            if (options.TryGetValue("--coordination-key", out var coordinator)) binding["coordination_key"] = coordinator;
            binding["subjects"] = Copy(catalog["subjects"]);
            var excluded = new SortedDictionary<string, string>(ChangedSnapshot.PathOrder);
            foreach (var entry in Objects(cache["entries"]))
                if (entry["comprehensive_exclusion"] is { } hint)
                    excluded.Add(Str(entry["review_id"])!, $"Conservative Comprehensive scope ({hint["reason"]}): {hint["assumption"]} Unreviewed; not a safety verdict.");
            if (excluded.Count > 0)
                binding["comprehensive_exclusions"] = new JsonObject(excluded.Select(p => KeyValuePair.Create(p.Key, (JsonNode?)(JsonNode)p.Value)));
        }
        else if (inventory != null && (command != "state-end" || repository == null))
        {
            var saved = FindingContract.ReadInventory(Read(Path.Combine(inventory, "scan-cache.json")));
            string? bound = Str(saved["identity_catalog"]?["repository"]?["repository_key"]);
            Require(repository == null || repository == bound, "Repository key differs from inventory");
            repository = bound;
            if (root != null) ValidateLocalFolder(root, bound ?? throw new InvalidDataException("Missing repository key"));
        }
        string key = StateStreamKey(repository ?? throw new ArgumentException("State requires a bound repository key"), name);
        if (command is "state-history" or "state-status") return Journal(store, key, command == "state-history");
        if (options.TryGetValue("--claim", out var claim))
        {
            Require(root != null && (command == "state-end" || project != null) && !options.ContainsKey("--owner") && !options.ContainsKey("--generation"),
                "A private claim supplies the generation and owner for this project or source root");
            ProjectReceipt.Outside(root!, Path.GetFullPath(claim));
            var receipt = Typed(Read(claim), "result", JsonValueKind.Object);
            Require(Text(receipt, "status") == "claimed" && Text(receipt, "stream_key") == key, "Private claim does not own this review stream");
            options.Add("--generation", Number(receipt, "generation").ToString(CultureInfo.InvariantCulture));
            options.Add("--owner", Text(receipt, "owner"));
        }
        using var stage = project != null && command == "state-record" ? ManualAdmission.Stage(store, root!, Need("--run")) : null;
        JsonObject action;
        if (command == "state-claim")
            action = new() { ["kind"] = "claim", ["repository_key"] = repository, ["stream"] = name, ["binding"] = binding, ["attempt_id"] = Need("--attempt-id"),
                ["expected_generation"] = Count("--expected-generation"), ["retry"] = Switch("--retry") };
        else if (command == "state-plan")
        {
            var plan = MaterializePlan(root!, binding!, cache!, Read(Need("--input")));
            ValidateLiveRuntime(plan["runtime"], root!, options);
            BoundProjectInventory(root!, inventory!, out var rechecked);
            Require(rechecked == Str(binding!["inventory_input_fingerprint"]), "Source or inventory changed while preparing the plan");
            action = new() { ["kind"] = "plan", ["key"] = key, ["generation"] = Count("--generation"), ["owner"] = Need("--owner"),
                ["expected_plan_id"] = options.GetValueOrDefault("--expected-plan-id"), ["plan"] = plan };
        }
        else if (command == "state-record")
        {
            string? reviewer = options.GetValueOrDefault("--reviewer");
            if (reviewer != null) ProjectReceipt.ValidateLabel(reviewer, "reviewer");
            var report = FindingReport(stage?.Run ?? Need("--run"), null, root, Switch("--allow-partial"), false, reviewer, InventoryRequestValidator(cache!, root!));
            report = FindingContract.ReadReview(JsonSerializer.SerializeToElement(report, OutputContext.Default.JsonObject), "FindingReport");
            stage?.Seal(project!, Count("--generation"), report);
            var records = report["decision_records"]?.AsArray() ?? [];
            Require((ulong)records.Count == Num(report["summary"]!["reviewed"]), "State requires native decision records for every reviewed item");
            var links = new JsonArray();
            if (options.TryGetValue("--supersessions", out var path))
            {
                var values = Read(path);
                Require(values.ValueKind == JsonValueKind.Array, "Expected a supersession array");
                foreach (var value in values.EnumerateArray())
                {
                    Require(value.ValueKind == JsonValueKind.Object && value.EnumerateObject().All(p => p.Name is "decision_id" or "parents" or "reason"), "Invalid supersession");
                    links.Add((JsonNode)new JsonObject { ["decision_id"] = Text(value, "decision_id"), ["parents"] = ScanReport.Strings(Typed(value, "parents", JsonValueKind.Array)
                        .EnumerateArray().Select(v => v.ValueKind == JsonValueKind.String ? v.GetString()! : throw new InvalidDataException("Invalid supersession parent"))), ["reason"] = Text(value, "reason") });
                }
            }
            action = new() { ["kind"] = "record", ["key"] = key, ["generation"] = Count("--generation"), ["owner"] = Need("--owner"),
                ["records"] = Copy(records), ["supersessions"] = links, ["provenance"] = new JsonObject { ["tool"] = Copy(report["tool"]), ["triage"] = Copy(report["triage"]), ["impact_scope"] = Copy(report["scan"]!["impact_scope"]) } };
        }
        else
            action = new() { ["kind"] = "end", ["key"] = key, ["generation"] = Count("--generation"), ["owner"] = Need("--owner"), ["status"] = Need("--status") };
        var admitted = project?["admitted_report"];
        if (command == "state-end" && project != null && (admitted != null || claim != null))
        {
            action["inventory_input_fingerprint"] = Copy(project["inventory_fingerprint"]);
            if (admitted != null)
            {
                Require(Num(admitted["generation"]) == Count("--generation"), "Project report belongs to a different generation");
                ManualAdmission.CheckFindings(projectPath!, project);
                action["findings_sha256"] = Copy(admitted["findings_sha256"]);
            }
        }
        JsonObject result;
        string operation = Need("--operation-key");
        bool finish = retention && Str(action["status"]) == "finished";
        Microsoft.Win32.SafeHandles.SafeFileHandle? knowledgeLock = null;
        try
        {
            if (command == "state-record" && !temporary)
                knowledgeLock = LockKnowledgeStore(root!, cache!["identity_catalog"]!["repository"]!, ref memory);
            else if (finish)
            {
                try
                {
                    cache = FindingContract.ReadInventory(Read(Path.Combine(inventory!, "scan-cache.json")));
                    knowledgeLock = LockKnowledgeStore(root!, cache["identity_catalog"]!["repository"]!, ref memory);
                }
                catch (Exception e) when (MemoryUnavailable(e)) { /* An unbound manual close can precede local retention. */ }
            }
            void Validate(LocalReviewState state)
            {
                if (knowledgeLock == null) return;
                bool requiresPackage;
                try
                {
                    var records = finish ? state.CurrentRecords(key, false) : action["records"]!.AsArray();
                    requiresPackage = RequiresWorkPackage(root!, memory!, cache!, finish ? InventoryFingerprint(cache!) : Str(binding!["inventory_input_fingerprint"])!, records);
                }
                catch (Exception e) when (finish && MemoryUnavailable(e)) { return; }
                catch (Microsoft.Data.Sqlite.SqliteException e) { throw new InvalidDataException($"Local knowledge database: {e.Message}", e); }
                Require(!requiresPackage, "Review with applicable knowledge requires its exact work package");
            }
            result = Journal(store, key, false, operation, action, Validate);
        }
        finally { knowledgeLock?.Dispose(); }
        if (command == "state-end" && temporary)
            result["memory"] = new JsonObject { ["status"] = "skipped", ["reason"] = "temporary_mode" };
        else if (retention && Str(action["status"]) == "cancelled")
            result["memory"] = new JsonObject { ["status"] = "skipped", ["reason"] = "attempt_cancelled" };
        else if (retention)
        {
            try
            {
                var retained = MemoryOperation("memory-retain", root!, inventory!, memory, null, name, null,
                    new RetentionRequest(store, Count("--generation"), Num(result["sequence"]), repository));
                retained["status"] = "retained";
                result["memory"] = retained;
            }
            catch (Exception e) when (MemoryUnavailable(e)) { result["memory"] = new JsonObject { ["status"] = "pending", ["reason"] = e.Message }; }
        }
        if (stage != null) result["project_run"] = stage.Publish(Num(result["sequence"])!.Value, project!);
        if (command == "state-end" && admitted != null)
        {
            result["project_run"] = ChangedPaths.Resolve(Path.GetFullPath(projectPath!));
            result["admitted_report"] = Copy(admitted);
        }
        return result;
    }

    private static bool MemoryUnavailable(Exception e) => e is IOException or InvalidDataException or UnauthorizedAccessException or
        ArgumentException or JsonException or Microsoft.Data.Sqlite.SqliteException;
}
