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
        string? memory = options.GetValueOrDefault("--memory-store"), mode = options.GetValueOrDefault("--memory-mode");
        bool temporary = TemporaryMemory(mode, memory);
        if (command == "state-end" && mode == "persistent")
            throw new ArgumentException("Persistent retention requires a source root and inventory");
        string name = Need("--stream"), store = Path.GetFullPath(Need("--store"));
        string? inventory = options.GetValueOrDefault("--inventory"), root = options.GetValueOrDefault("--source-root"), repository = options.GetValueOrDefault("--repository-key");
        if (root != null) { root = BoundRoot(root); ProjectReceipt.Outside(root, store); }
        JsonObject? cache = null, binding = null;
        if (command is "state-claim" or "state-record")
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
        else if (inventory != null)
        {
            var saved = FindingContract.ReadInventory(Read(Path.Combine(inventory, "scan-cache.json")));
            string? bound = Str(saved["identity_catalog"]?["repository"]?["repository_key"]);
            Require(repository == null || repository == bound, "Repository key differs from inventory");
            repository = bound;
        }
        string key = StateStreamKey(repository ?? throw new ArgumentException("State requires a bound repository key"), name);
        if (command is "state-history" or "state-status") return Journal(store, key, command == "state-history");
        JsonObject action;
        if (command == "state-claim")
            action = new() { ["kind"] = "claim", ["repository_key"] = repository, ["stream"] = name, ["binding"] = binding, ["attempt_id"] = Need("--attempt-id"),
                ["expected_generation"] = Count("--expected-generation"), ["retry"] = Switch("--retry") };
        else if (command == "state-record")
        {
            string? reviewer = options.GetValueOrDefault("--reviewer");
            if (reviewer != null) ProjectReceipt.ValidateLabel(reviewer, "reviewer");
            var report = FindingReport(Need("--run"), null, root, Switch("--allow-partial"), false, reviewer, InventoryRequestValidator(cache!, root!));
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
        }
        else
            action = new() { ["kind"] = "end", ["key"] = key, ["generation"] = Count("--generation"), ["owner"] = Need("--owner"), ["status"] = Need("--status") };
        Action? validate = null;
        using var knowledgeLock = command == "state-record" && !temporary
            ? LockKnowledgeStore(root!, cache!["identity_catalog"]!["repository"]!, ref memory) : null;
        if (knowledgeLock != null)
            validate = () =>
            {
                try { CheckManualKnowledge(root!, memory!, cache!, Str(binding!["inventory_input_fingerprint"])!, action["records"]!.AsArray()); }
                catch (Microsoft.Data.Sqlite.SqliteException e) { throw new InvalidDataException($"Local knowledge database: {e.Message}", e); }
            };
        var result = Journal(store, key, false, Need("--operation-key"), action, validate);
        if (command == "state-end" && options.GetValueOrDefault("--memory-mode") == "temporary")
            result["memory"] = new JsonObject { ["status"] = "skipped", ["reason"] = "temporary_mode" };
        return result;
    }
}
