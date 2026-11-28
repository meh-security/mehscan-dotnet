using Mehscan.Reporting;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static JsonObject InventoryTimings(long inventoryMilliseconds)
    {
        // A continued inventory reuses its scan, including all per-file analysis.
        var scan = new JsonObject();
        foreach (string field in "total_microseconds rule_loading_microseconds discovery_microseconds rule_compilation_microseconds source_loading_and_secret_scan_microseconds source_read_microseconds rust_module_configuration_microseconds loading_secret_scan_microseconds project_symbols_microseconds node_project_context_microseconds object_input_context_microseconds csharp_model_context_microseconds csharp_rpc_context_microseconds java_project_context_microseconds go_project_context_microseconds drogon_project_context_microseconds native_invalidation_context_microseconds native_copy_context_microseconds python_project_context_microseconds worker_count finalization_microseconds".Split(' ')) scan[field] = 0;
        var analysis = new JsonObject();
        foreach (string field in "files total_microseconds parse_context_microseconds declarative_rules_microseconds symbol_rules_microseconds summaries_microseconds native_pass_microseconds security_paths_microseconds postprocessing_microseconds declarative_patterns_considered declarative_patterns_skipped declarative_patterns_executed".Split(' ')) analysis[field] = 0;
        scan["file_analysis"] = analysis;
        return new() { ["scan"] = scan, ["native_milliseconds"] = 0, ["inventory_milliseconds"] = inventoryMilliseconds };
    }

    public static JsonObject ContinueMarkers(string root, string directory, int page, string output, bool? material, string? repositoryKey, string? sourceRepositoryKey)
    {
        root = BoundRoot(root);
        var cache = ReadInventoryCache(directory, root, out _);
        bool include = Flag(cache["include_review_material"]);
        Require(material == null || material == include, "Continuation must retain the cached review-material scope");
        var catalog = cache["identity_catalog"]?.AsObject() ?? throw new InvalidDataException("Missing native identity catalog");
        var repository = catalog["repository"]!;
        if (repositoryKey != null || sourceRepositoryKey != null || repository["repository_key"] == null)
        {
            foreach (string key in new[] { repositoryKey, sourceRepositoryKey }.OfType<string>())
                Require(key.Length > 0 && key.Trim() == key && Encoding.UTF8.GetByteCount(key) <= 512 && !key.Any(char.IsControl) &&
                    !key.Contains("://", StringComparison.Ordinal) && !key.Contains('@') && !Path.IsPathFullyQualified(key), "Invalid identity repository key");
            repository["repository_key"] = repositoryKey;
            repository["source_repository_key"] = sourceRepositoryKey;
        }
        var files = new Repository(root).Discover().ToDictionary(f => f.Relative);
        var (markers, accounting) = MutationPage(files.Values, cache["scan"]!.AsObject(), page, include);
        var order = ChangedSnapshot.PathOrder;
        var subjects = new JsonObject();
        var entries = new JsonArray();
        var indexes = new Dictionary<string, ReviewOperationIdentity>();
        foreach (var e in markers.OrderBy(e => IsReviewMaterial(Str(e["location"]!["path"])!))
            .ThenBy(e => Str(e["location"]!["path"])!, order).ThenBy(e => Str(e["enclosing_symbol"])!, order))
        {
            string path = Str(e["location"]!["path"])!, symbol = Str(e["enclosing_symbol"])!;
            if (!indexes.TryGetValue(path, out var index)) indexes.Add(path, index = new(files[path]));
            var subject = QuestionSubject(index, catalog, e);
            string id = ObservationId(path, symbol, Str(e["id"])!);
            subjects.Add(id, subject);
            var entry = Pick(e, "rule_id", "capability", "cwe_candidates");
            entry["review_id"] = id;
            entry["review_kind"] = "observation";
            entry["path"] = path;
            entry["line"] = Copy(e["location"]!["start"]!["line"]);
            entry["symbol"] = symbol;
            entry["evidence_strength"] = "operation";
            entry["identity"] = Pick(subject, "anchor_id", "occurrence_key", "subject_key", "continuity");
            entries.Add((JsonNode)entry);
        }
        catalog["subjects"] = new JsonObject(subjects.OrderBy(p => p.Key, order).Select(p => KeyValuePair.Create(p.Key, Copy(p.Value))));
        cache["entries"] = entries;
        cache["marker_admission"] = accounting;
        cache = FindingContract.ReadInventory(JsonSerializer.SerializeToElement(cache, OutputContext.Default.JsonObject));
        WriteNewInventory(output, root, cache, InventoryFingerprint(cache), allowExisting: true);
        return new() { ["overview"] = Path.Combine(output, "overview.json"), ["inventory"] = Path.Combine(output, "inventory.json"), ["review_count"] = entries.Count };
    }
}
