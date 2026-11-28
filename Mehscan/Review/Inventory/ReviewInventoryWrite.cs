using System.Text.Json.Nodes;
using System.Text.Json;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static void WriteNewInventory(string directory, string root, JsonObject inventory, string fingerprint, bool allowExisting = false)
    {
        directory = Path.GetFullPath(directory);
        if (Path.Exists(directory) && !(allowExisting && Directory.Exists(directory))) throw new IOException("Inventory output must be a new directory");
        if (!allowExisting) Reporting.ProjectReceipt.Outside(root, directory);
        string parent = Path.GetDirectoryName(directory) ?? throw new IOException("Inventory requires an output directory");
        Directory.CreateDirectory(parent);
        parent = ChangedPaths.Resolve(parent);
        if (!allowExisting) Reporting.ProjectReceipt.Outside(root, Path.Combine(parent, Path.GetFileName(directory)));
        var totals = inventory["scan"]!["coverage"]!["totals"];
        var summary = Pick(inventory, "schema_version", "source_fingerprint", "include_review_material", "identity_catalog", "entries", "admission_audit", "marker_admission");
        var entries = Objects(inventory["entries"]).ToArray();
        summary["input_fingerprint"] = fingerprint;
        summary["review_count"] = entries.Length;
        summary["coverage"] = Copy(totals);
        summary["impact_scope"] = Copy(inventory["scan"]!["impact_scope"]);
        var overview = Pick(summary, "schema_version", "source_fingerprint", "input_fingerprint", "review_count", "coverage", "impact_scope", "marker_admission");
        overview["native_identity"] = inventory["identity_catalog"] is {} identity ? Pick(identity, "schema_version", "repository", "assessment_context", "source_fingerprint") : null;
        overview["by_capability"] = Counts(entries.Select(e => Str(e["capability"])!));
        overview["by_cwe"] = Counts(entries.SelectMany(e => Words(e, "cwe_candidates")));
        overview["by_operand_fact"] = Counts(entries.SelectMany(e => Objects(e["operand_facts"]).Select(f => Str(f["kind"])!).Distinct().DefaultIfEmpty("unclassified")));
        overview["deterministic_operand_closures"] = Objects(inventory["admission_audit"]!["closed_operands"]).Count();
        var hints = entries.Select(e => e["value_hint"]).OfType<JsonObject>().ToArray();
        overview["value_deferred_count"] = hints.Length;
        overview["value_active_count"] = entries.Length - hints.Length;
        overview["value_deferrals_by_reason"] = Counts(hints.Select(h => Str(h["reason"])!));
        overview["value_conditional_count"] = hints.Count(h => h["depends_on"] != null || Str(h["reason"]) == "php_relationship_research");
        overview["value_dependency_count"] = hints.Select(h => Str(h["depends_on"])).OfType<string>().Distinct().Count();
        overview["top_areas"] = new JsonArray(entries.GroupBy(e => string.Join('/', Str(e["path"])!.Split('/').Take(2))).OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key, ChangedSnapshot.PathOrder).Take(40).Select(g => (JsonNode)new JsonArray((JsonNode)g.Key, (JsonNode)g.Count())).ToArray());
        string staging = Path.Combine(parent, ".mehscan-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(staging);
        try
        {
            JsonOutput.WriteResult(summary, OutputContext.Default.JsonObject, Path.Combine(staging, "inventory.json"));
            JsonOutput.WriteResult(overview, OutputContext.Default.JsonObject, Path.Combine(staging, "overview.json"));
            File.WriteAllText(Path.Combine(staging, "scan-cache.json"), WireJson(inventory));
            if (allowExisting && Directory.Exists(directory))
            {
                var installed = new List<(string Destination, string? Backup)>();
                try
                {
                    foreach (string name in new[] { "scan-cache.json", "inventory.json", "overview.json" })
                    {
                        string file = Path.Combine(staging, name), destination = Path.Combine(directory, name);
                        string? backup = File.Exists(destination) ? file + ".bak" : null;
                        if (backup == null) File.Move(file, destination);
                        else File.Replace(file, destination, backup);
                        installed.Add((destination, backup));
                    }
                }
                catch
                {
                    foreach (var (destination, backup) in installed.AsEnumerable().Reverse())
                        if (backup == null) File.Delete(destination);
                        else File.Move(backup, destination, true);
                    throw;
                }
            }
            else Directory.Move(staging, directory);
        }
        finally { if (Directory.Exists(staging)) Directory.Delete(staging, true); }

        static JsonObject Counts(IEnumerable<string> values)
        {
            var counts = new JsonObject();
            foreach (var group in values.GroupBy(v => v).OrderBy(g => g.Key, ChangedSnapshot.PathOrder)) counts[group.Key] = group.Count();
            return counts;
        }
    }
}
