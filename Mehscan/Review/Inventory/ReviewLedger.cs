using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static readonly Lazy<JsonNode> TriageContract = new(() =>
    {
        using var file = typeof(ReviewBundles).Assembly.GetManifestResourceStream("triage-contract.json")!;
        return JsonNode.Parse(file)!;
    });

    public static JsonObject BuildLedger(string directory, string history, string output)
    {
        var document = Read(Path.Combine(directory, "scan-cache.json"));
        string root = Text(Field(document, "scan"), "root");
        var cache = ValidateInventoryCache(document, root, out var input);
        var inventory = Read(Path.Combine(directory, "inventory.json"));
        Require(Text(inventory, "input_fingerprint") == input, "Inventory summary differs from its scan cache");
        string fingerprint = Text(inventory, "source_fingerprint");
        var entries = Typed(inventory, "entries", JsonValueKind.Array);
        var known = entries.EnumerateArray().Select(e => Text(e, "review_id")).ToHashSet(StringComparer.Ordinal);
        var validate = InventoryRequestValidator(cache, root);
        var reviewed = new SortedDictionary<string, string>(ChangedSnapshot.PathOrder);
        var conflicts = new SortedSet<string>(ChangedSnapshot.PathOrder);
        string[] roots = history.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Require(roots.Length > 0, "History requires at least one run root");
        foreach (var folder in roots)
        {
            var overview = Read(Path.Combine(folder, "inventory", "overview.json"));
            Require(Text(overview, "source_fingerprint") == fingerprint && Text(overview, "input_fingerprint") == input, "History has different scan inputs");
            foreach (string run in HistoryRuns(folder, 3))
            {
                var binding = Read(Path.Combine(run, "input-binding.json"));
                Require(binding.ValueKind == JsonValueKind.Object && binding.EnumerateObject().All(p => p.Name is "source_fingerprint" or "input_fingerprint" or "requests") &&
                    Text(binding, "source_fingerprint") == fingerprint && (!binding.TryGetProperty("input_fingerprint", out var value) ||
                    value.ValueKind == JsonValueKind.Null || value.ValueKind == JsonValueKind.String && value.GetString() == input), "Different or missing history input binding");
                var requests = Typed(binding, "requests", JsonValueKind.Object);
                Require(requests.EnumerateObject().All(p => p.Value.ValueKind == JsonValueKind.String), "Invalid history request digest");
                ReadRun(run, null, root, true, Consume, out _, requests);
            }
        }
        foreach (var id in conflicts) reviewed.Remove(id);
        var decisions = new JsonObject();
        foreach (var (id, decision) in reviewed) decisions[id] = decision;
        var ledger = new JsonObject { ["schema_version"] = "2", ["source_fingerprint"] = fingerprint, ["input_fingerprint"] = input,
            ["inventory_count"] = entries.GetArrayLength(), ["reviewed"] = decisions, ["conflicts"] = ScanReport.Strings(conflicts) };
        JsonOutput.WriteResult(ledger, OutputContext.Default.JsonObject, output);
        return new() { ["source_fingerprint"] = fingerprint, ["inventory_count"] = entries.GetArrayLength(), ["reviewed_count"] = reviewed.Count,
            ["conflicts"] = ScanReport.Strings(conflicts), ["output"] = output };

        void Consume(BoundRequest request, JsonObject response)
        {
            validate(request);
            foreach (var result in Objects(response["results"]))
            {
                string id = Str(result["review_id"])!, decision = Str(result["decision"])!;
                Require(known.Contains(id), $"History review ID {id} is absent from inventory");
                if (reviewed.TryGetValue(id, out string? prior) && prior != decision) conflicts.Add(id);
                reviewed[id] = decision;
            }
        }
    }

    private static Action<BoundRequest> InventoryRequestValidator(JsonObject cache, string root)
    {
        var scan = cache["scan"]!.AsObject();
        var evidence = Objects(scan["evidence"]).ToDictionary(e => Str(e["id"])!, StringComparer.Ordinal);
        var candidates = new Lazy<Dictionary<string, JsonObject>>(() => Objects(ScanCandidates.Build(scan)["candidates"])
            .Select(e => FindingContract.ReadReview(JsonSerializer.SerializeToElement(e, OutputContext.Default.JsonObject), "Candidate"))
            .ToDictionary(e => Str(e["id"])!));
        var markers = new Lazy<Dictionary<string, JsonObject>>(() => MutationPage(new Repository(root).Discover(), scan, checked((int)(ulong)cache["marker_admission"]!["page"]!),
            Flag(cache["include_review_material"])).Evidence.Select(e => FindingContract.ReadReview(JsonSerializer.SerializeToElement(e, OutputContext.Default.JsonObject), "Evidence"))
            .ToDictionary(e => Str(e["id"])!));
        return request =>
        {
            var bundle = request.Bundle;
            Require(JsonNode.DeepEquals(bundle["impact_scope"], scan["impact_scope"]) && JsonNode.DeepEquals(bundle["triage_contract"], TriageContract.Value), "History review scope or contract changed");
            if (cache["identity_catalog"] is {} saved)
            {
                var current = bundle["identity_catalog"];
                Require(current is JsonObject && JsonNode.DeepEquals(current["repository"], saved["repository"]) &&
                    JsonNode.DeepEquals(current["source_fingerprint"], saved["source_fingerprint"]) &&
                    current["subjects"]!.AsObject().All(p => JsonNode.DeepEquals(saved["subjects"]?[p.Key], p.Value)), "History native identity differs from inventory");
            }
            foreach (var review in Objects(bundle["reviews"]))
            {
                if (review["candidate"] is {} candidate)
                    Require(JsonNode.DeepEquals(candidates.Value.GetValueOrDefault(Str(candidate["id"])!), candidate), "History candidate differs from inventory");
                else
                    foreach (var fact in Objects(review["evidence"]))
                    {
                        string id = Str(fact["id"])!;
                        var actual = evidence.GetValueOrDefault(id) ?? markers.Value.GetValueOrDefault(id);
                        Require(JsonNode.DeepEquals(actual, fact), $"History evidence {id} differs from inventory");
                    }
            }
        };
    }

    private static IEnumerable<string> HistoryRuns(string root, int depth)
    {
        if (File.Exists(Path.Combine(root, "manifest.json"))) yield return root;
        if (depth == 0) yield break;
        foreach (string directory in Directory.EnumerateDirectories(root))
        {
            if (Path.GetFileName(directory) == "inventory" || (File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0) continue;
            foreach (string run in HistoryRuns(directory, depth - 1)) yield return run;
        }
    }
}
