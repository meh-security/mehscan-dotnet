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
        var close = options.TryGetValue("--close-receipt", out var closePath) ? AuditClose.ReadReceipt(closePath, options) : null;
        Require(close != null || !options.ContainsKey("--policy"), "A continuation policy requires --close-receipt");
        string? projectPath = close?.Project ?? options.GetValueOrDefault("--project-run");
        var project = projectPath == null ? null : SupplyProjectOptions(command, options, projectPath);
        string? memory = options.GetValueOrDefault("--memory-store"), mode = options.GetValueOrDefault("--memory-mode");
        string? deployment = options.GetValueOrDefault("--deployment");
        if (deployment != null) ProjectReceipt.ValidateLabel(deployment, "deployment");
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
        if (command is "state-claim" or "state-record" or "state-plan" or "state-work" or "state-allocate" or "state-pending" or "state-pending-batch" or "state-fact" or "state-model-checkpoint")
        {
            inventory = Need("--inventory");
            root ??= BoundRoot(Need("--source-root"));
            cache = BoundProjectInventory(root, inventory, out var input);
            var catalog = cache["identity_catalog"]!;
            repository = Str(catalog["repository"]!["repository_key"]);
            binding = new() { ["repository"] = Copy(catalog["repository"]), ["assessment_context"] = Copy(catalog["assessment_context"]),
                ["source_fingerprint"] = Copy(catalog["source_fingerprint"]), ["inventory_input_fingerprint"] = input, ["impact_scope"] = Copy(cache["scan"]!["impact_scope"]) };
            if (deployment != null) binding["deployment"] = deployment;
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
            Require((root != null && command == "state-end" || project != null) && !options.ContainsKey("--owner") && !options.ContainsKey("--generation"),
                "A private claim supplies the generation and owner for this project or source root");
            ProjectReceipt.Outside(root ?? Str(project!["source_root"])!, Path.GetFullPath(claim));
            var receipt = Typed(Read(claim), "result", JsonValueKind.Object);
            Require(Text(receipt, "status") == "claimed" && Text(receipt, "stream_key") == key, "Private claim does not own this review stream");
            options.Add("--generation", Number(receipt, "generation").ToString(CultureInfo.InvariantCulture));
            options.Add("--owner", Text(receipt, "owner"));
        }
        if (command == "state-model-checkpoint")
        {
            Require(!temporary, "A model checkpoint requires persistent review memory");
            return RecordThreatModelCheckpoint(root!, cache!, binding!, memory, store, key, Count("--generation"), Need("--owner"),
                Need("--input"), Need("--operation-key"), options.GetValueOrDefault("--evidence-directory"));
        }
        if (command == "state-work")
        {
            string[]? ids = options.TryGetValue("--review-ids", out var list) ? list.Length == 0 ? [] : list.Split(',') : null;
            using var guard = temporary ? null : LockKnowledgeStore(root!, binding!["repository"]!, ref memory);
            var work = Journal(store, key, false, project: state => state.Work(key, Count("--generation"), Need("--owner"), binding!, ids,
                Switch("--resume-only"), options.GetValueOrDefault("--assignment"), Switch("--read-completed-assignment"),
                WorkKnowledge.Load(root!, memory, cache!, Str(binding!["inventory_input_fingerprint"])!, name, deployment)));
            ValidateLiveRuntime(work["payload"]!["runtime"], root!, options);
            return work;
        }
        JsonObject? package = null;
        if (options.TryGetValue("--work-package", out var workPath))
        {
            if (command == "state-allocate") ProjectReceipt.Outside(root!, Path.GetFullPath(workPath));
            package = ReadWorkPackage(workPath);
            if (command is "state-allocate" or "state-record") ValidateLiveRuntime(package["payload"]!["runtime"], root!, options);
        }
        JsonObject Owned(string kind) => new() { ["kind"] = kind, ["key"] = key, ["generation"] = Count("--generation"), ["owner"] = Need("--owner") };
        using var stage = project != null && command == "state-record" ? ManualAdmission.Stage(store, root!, Need("--run")) : null;
        JsonObject action;
        if (command == "state-claim")
        {
            action = new() { ["kind"] = "claim", ["repository_key"] = repository, ["stream"] = name, ["binding"] = binding, ["attempt_id"] = Need("--attempt-id"),
                ["expected_generation"] = close?.Generation ?? Count("--expected-generation"), ["retry"] = close != null || Switch("--retry") };
            if (options.TryGetValue("--parent-model-claim", out var parentClaim))
            {
                Require(close == null && Flag(action["retry"]), "Model handoff requires an active claim retry");
                ProjectReceipt.Outside(root!, Path.GetFullPath(parentClaim));
                var receipt = Typed(Read(parentClaim), "result", JsonValueKind.Object);
                Require(Text(receipt, "status") == "claimed" && Text(receipt, "stream_key") == key &&
                    Number(receipt, "generation") == Count("--expected-generation"), "Model handoff must own the current review generation");
                action["parent_model_owner"] = Text(receipt, "owner");
            }
            if (close != null)
            {
                action["audit_parent"] = Copy(close.Parent);
                if (options.TryGetValue("--policy", out var policy))
                {
                    action["continuation_policy"] = policy;
                    if (project!["routed_source_generation"] != null) action["routed_source_generation"] = Copy(project["routed_source_generation"]);
                }
            }
        }
        else if (command == "state-release")
        {
            action = Owned("release");
            action["assignment"] = Need("--assignment");
        }
        else if (command == "state-allocate")
        {
            Require(package != null && JsonNode.DeepEquals(package["payload"]!["inventory_input_fingerprint"], binding!["inventory_input_fingerprint"]), "Allocation requires a work package for this inventory");
            string worker = Need("--worker");
            ProjectReceipt.ValidateLabel(worker, "worker");
            action = Owned("allocate");
            action["assignment"] = IdentityHash("mehscanAssignment/v1", new JsonArray((JsonNode)key, Copy(action["generation"]), (JsonNode)Need("--operation-key")));
            action["worker"] = worker;
            action["reserve_calls"] = options.ContainsKey("--reserve-calls") ? Count("--reserve-calls") : null;
        }
        else if (command is "state-pending" or "state-pending-batch" or "state-fact")
        {
            action = Owned(command[6..].Replace('-', '_'));
            action["inventory_input_fingerprint"] = Copy(binding!["inventory_input_fingerprint"]);
            var input = Read(Need("--input"));
            if (command == "state-fact")
            {
                ContractFields(input, "schema_version", "question_id", "answer", "evidence");
                Require(Text(input, "schema_version") == "1", "Unsupported fact schema");
                action["question_id"] = Text(input, "question_id");
                action["answer"] = Text(input, "answer");
                action["evidence"] = MapObjects(Array(input, "evidence").Select(e => MaterializeReference(root!, binding!, e)));
                BoundProjectInventory(root!, inventory!, out var rechecked);
                Require(rechecked == Str(binding["inventory_input_fingerprint"]), "Source or inventory changed while reading evidence");
            }
            else if (command == "state-pending-batch")
            {
                Require(input.ValueKind == JsonValueKind.Array && input.GetArrayLength() is >= 1 and <= 256, "Expected one to 256 pending questions");
                action["drafts"] = MapObjects(input.EnumerateArray().Select(ReadPendingDraft));
            }
            else action["draft"] = ReadPendingDraft(input);
        }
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
            var provenance = action["provenance"]!.AsObject();
            if (package != null)
            {
                var payload = package["payload"]!;
                provenance["work_package_id"] = Copy(package["package_id"]);
                if (payload["runtime"] is {} runtime)
                {
                    provenance["runtime"] = Copy(runtime);
                    if (runtime["orchestration"] != null)
                        provenance["review_execution"] = ReviewExecution(Need("--review-execution"), package, records, stage?.Run ?? Need("--run"), root!);
                }
                provenance["evidence_update_ids"] = JsonStrings(Objects(payload["evidence_updates"]).Select(f => Str(f["fact_id"])!));
            }
            Require(!options.ContainsKey("--review-execution") || provenance["review_execution"] != null, "Execution receipt requires a tiered runtime");
            stage?.Seal(project!, Count("--generation"), report);
        }
        else
            action = new() { ["kind"] = "end", ["key"] = key, ["generation"] = Count("--generation"), ["owner"] = Need("--owner"), ["status"] = Need("--status") };
        if (deployment != null && command is "state-plan" or "state-record" or "state-allocate" or "state-end") action["deployment"] = deployment;
        if (package != null) action["work_package"] = package;
        if (command == "state-record" && options.TryGetValue("--assignment", out var assignment)) action["assignment"] = assignment;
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
        string? auditBuild = close == null ? null : EngineDigest();
        bool finish = retention && Str(action["status"]) == "finished";
        Microsoft.Win32.SafeHandles.SafeFileHandle? knowledgeLock = null;
        try
        {
            if ((command == "state-record" || package != null) && !temporary)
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
                if (close != null) state.CheckAuditBuild(key, close.Generation, close.Parent, auditBuild!);
                else if (command == "state-end" && Str(action["status"]) == "finished")
                {
                    state.CheckCloseModel(key, knowledgeLock == null ? null : memory, cache);
                    WorkKnowledge? selection = null;
                    if (knowledgeLock != null)
                    {
                        try { selection = WorkKnowledge.Load(root!, memory, cache!, InventoryFingerprint(cache!), name, deployment); }
                        catch (Exception e) when (MemoryUnavailable(e)) { /* The state determines whether a memory binding is required. */ }
                    }
                    state.CheckCloseKnowledge(key, selection);
                }
                else if (command == "state-record" || package != null)
                {
                    var selection = state.ForCurrentModel(key, WorkKnowledge.Load(root!, memory, cache!, Str(binding!["inventory_input_fingerprint"])!, name, deployment));
                    if (package != null)
                    {
                        var payload = package["payload"]!.AsObject();
                        var context = selection.Context(payload, binding!);
                        Require(JsonNode.DeepEquals(payload["knowledge"], context), "Applicable knowledge changed. Request fresh work.");
                        if (context != null) payload["knowledge"] = context;
                    }
                    else Require(selection.Sharing == null && Objects(action["records"]).All(r => !selection.Premises(r["identity"]!).Any()), "Review with applicable knowledge requires its exact work package");
                }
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
        if (stage != null) result["project_run"] = stage.Publish(Num(result["sequence"])!.Value, project!, action["work_package"]);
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
