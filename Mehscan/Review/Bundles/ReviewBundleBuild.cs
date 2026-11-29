using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal readonly record struct BundleOptions(
    string? Inventory = null, string[]? ReviewIds = null, string? Ledger = null,
    string? RepositoryKey = null, string? SourceRepositoryKey = null,
    string? ScopeLabel = null, string? Project = null, string? Revision = null);

internal static partial class ReviewBundles
{
    private sealed record BundleItem(string Id, string Capability, bool Path, string[] Cwes, JsonNode Anchor, JsonObject Playbook, JsonObject Review);
    private sealed record JobSelection(JsonObject Cache, HashSet<string> Ids, string Fingerprint);

    private static JobSelection? SelectJobReviews(string root, BundleOptions options, int? total)
    {
        string? directory = options.Inventory;
        Require((directory == null) == (options.ReviewIds == null), "--inventory and --review-ids must be used together");
        if (directory == null)
        {
            Require(options.Ledger == null, "--ledger requires a selected inventory");
            return null;
        }
        Require(options.RepositoryKey == null && options.SourceRepositoryKey == null && total == null,
            "Selected reviews inherit their inventory identity and review budget");
        var cache = ReadInventoryCache(directory, root, out var fingerprint);
        var ids = options.ReviewIds!.ToHashSet(StringComparer.Ordinal);
        var entries = Objects(cache["entries"]).ToArray();
        Require(ids.IsSubsetOf(entries.Select(e => Str(e["review_id"])!)), "Unknown review ID in inventory");
        if (options.Ledger is {} path)
        {
            var summary = new JsonObject { ["source_fingerprint"] = Copy(cache["source_fingerprint"]), ["input_fingerprint"] = fingerprint };
            var ledger = LoadLedger(path, summary, entries);
            Require(!ids.Overlaps(ledger.Reviewed.Keys), "Selected review is already finalized in the ledger");
        }
        return new(cache, ids, fingerprint);
    }

    private sealed record PackedBundle(string Name, string Wire, JsonObject Entry);

    public static JsonObject BuildRun(string root, string output, int context, bool material, int bytes, int count, int? total, BundleOptions options, TextWriter? timings)
    {
        Require(bytes is >= 16384 and <= 4194304 && count is >= 1 and <= 100 && total is null or >= 1 and <= 10000, "Invalid review bundle byte, item or run limit");
        var profile = timings == null ? null : new ReviewBuildProfile();
        var selection = SelectJobReviews(root, options, total);
        if (selection != null) profile?.Finish("inventory_validation");
        var job = BuildJobs(root, null, 0, context, material, options.RepositoryKey,
            options.SourceRepositoryKey, false, out string source, selection, profile);
        long jobsMs = profile?.ElapsedMilliseconds ?? 0;
        var items = Objects(job["reviews"]).Concat(Objects(job["observation_reviews"])).Select(BundleReview).ToArray();
        var deferred = new HashSet<string>();
        if (total is int cap && cap < items.Length)
        {
            var queues = items.GroupBy(i => i.Capability).OrderBy(g => FindingContract.FamilyOrder.Value[g.Key]).Select(g => new Queue<BundleItem>(g)).ToArray();
            Require(cap >= queues.Length, $"Review limit {cap} cannot reserve one review for each of the {queues.Length} capability families");
            var selected = new HashSet<string>();
            while (selected.Count < cap)
                foreach (var queue in queues)
                    if (selected.Count < cap && queue.TryDequeue(out var item)) selected.Add(item.Id);
            deferred.UnionWith(items.Select(i => i.Id).Where(id => !selected.Contains(id)));
        }
        var packed = new List<PackedBundle>();
        foreach (var group in items.Where(i => !deferred.Contains(i.Id)).GroupBy(i => (i.Path, i.Capability)))
            packed.AddRange(PackGroup(job, group.ToArray(), bytes, count));
        packed.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
        var scope = BundleScope(job);
        if (options.ScopeLabel is {} label) scope.Add((JsonNode)("Scope label: " + label));
        if (options.Project is {} project) scope.Add((JsonNode)("Project label: " + project));
        if (options.Revision is {} revision) scope.Add((JsonNode)("Source revision label: " + revision));
        var manifest = new JsonObject { ["schema_version"] = "1.0", ["root"] = ".", ["coverage"] = Copy(job["coverage"]!["totals"]), ["scope"] = scope };
        if (job["impact_scope"] != null) manifest["impact_scope"] = Copy(job["impact_scope"]);
        manifest["operation"] = "build_path_review_bundles"; manifest["job_fingerprint"] = Copy(job["fingerprint"]);
        manifest["max_input_bytes"] = bytes; manifest["max_reviews_per_bundle"] = count; manifest["admitted_review_count"] = items.Length;
        if (total != null) manifest["max_total_reviews"] = total;
        if (deferred.Count > 0) manifest["deferred_review_ids"] = JsonStrings(deferred.Order(StringComparer.Ordinal));
        manifest["review_count"] = items.Length - deferred.Count; manifest["bundle_count"] = packed.Count;
        manifest["bundles"] = MapObjects(packed.Select(p => p.Entry));
        long bundleMs = (profile?.ElapsedMilliseconds ?? 0) - jobsMs;
        WriteRun(output, manifest, packed, source, selection?.Fingerprint);
        if (profile != null) timings!.WriteLine(WireJson(profile.Result(jobsMs, bundleMs)));
        return manifest;
    }

    private static JsonArray BundleScope(JsonObject job)
    {
        bool material = Flag(job["include_review_material"]);
        var scope = new JsonArray((JsonNode)$"Review material policy: {(material ? "explicitly included" : "default production source")}; {job["review_material_excluded"]} non-deployed review items excluded.");
        if (job["impact_scope"] is JsonObject change)
        {
            scope.Add((JsonNode)$"Change scope: {change["strategy"]}; {change["changed_files"]!.AsArray().Count} changed paths, {change["included_file_count"]} included source files. Native result policy: {change["result_policy"]}.");
            foreach (string reason in Words(change, "reasons")) scope.Add((JsonNode)reason);
        }
        if (material) scope.Add((JsonNode)"Fixtures, tests, examples and teaching material may be included intentionally; these results do not establish deployed application vulnerabilities.");
        if (Str(job["operation"]) == "build_selected_review_jobs")
        {
            int count = Objects(job["reviews"]).Count() + Objects(job["observation_reviews"]).Count();
            scope.Add((JsonNode)$"Selected inventory chunk: {count} of {job["total_reviews"]} admitted reviews; remaining IDs are in the inventory.");
            return scope;
        }
        foreach (var (status, label) in new[] { ("scanned", "Scanned source files (results apply to this selection only)"), ("parse_failed", "ParseFailed source files"), ("unsupported", "Unsupported source files") })
        {
            var paths = Objects(job["coverage"]!["files"]).Where(f => Str(f["status"]) == status).Select(f => Str(f["path"])!).ToArray();
            if (paths.Length > 0) scope.Add((JsonNode)(label + ": " + string.Join(", ", paths)));
        }
        return scope;
    }

    private static BundleItem BundleReview(JsonObject review)
    {
        bool path = review["candidate"] != null;
        var anchors = ReviewAnchors(review);
        var actionable = path ? review["candidate"]!["sink"]! : anchors.FirstOrDefault(e => Str(e["kind"]) == "sink")
            ?? anchors.First(e => Str(e["kind"]) is "sensitive_operation" or "security_configuration");
        string capability = Str(path ? review["candidate"]!["capability"] : actionable["capability"])!;
        var cwes = path ? Words(review["candidate"]!, "cwe_candidates") : anchors.SelectMany(a => Words(a, "cwe_candidates"));
        var tags = path ? review["review_basis"]?["sink"] : actionable;
        var playbook = new JsonObject { ["bucket"] = PlaybookBucket(capability, tags == null ? [] : Words(tags, "tags")), ["mode"] = Copy(review["investigation"]!["readiness"]) };
        var projected = (JsonObject)review.DeepClone();
        ProjectFacts(projected, path ? actionable["location"]! : anchors[0]["location"]!);
        return new(Str(review["id"])!, capability, path, cwes.ToArray(), actionable, playbook, projected);
    }

    private static List<PackedBundle> PackGroup(JsonObject job, BundleItem[] items, int byteLimit, int itemLimit)
    {
        var first = items[0];
        string[] cwes = items.SelectMany(i => i.Cwes).Distinct().Order(StringComparer.Ordinal).ToArray();
        string scope = job["impact_scope"] == null ? "full" : "changed", kind = first.Path ? "path" : "observation";
        var category = new JsonObject { ["scope"] = scope, ["review_kind"] = kind, ["capability"] = first.Capability };
        if (cwes.Length > 0) category["cwe_candidates"] = JsonStrings(cwes);
        string cweSlug = cwes.Length switch { 0 => "review-only", <= 3 => string.Join('+', cwes).ToLowerInvariant(), _ => $"multi-cwe-{cwes.Length}" };
        var catalog = job["identity_catalog"]!.AsObject();
        var header = new JsonObject();
        foreach (var (name, value) in catalog) if (name != "subjects") header[name] = Copy(value);
        string fingerprint = Str(job["fingerprint"])!, contract = WireJson(job["triage_contract"]!);
        JsonObject Make(IReadOnlyList<BundleItem> chunk, int part, int parts)
        {
            var sorted = chunk.OrderBy(i => i.Id, StringComparer.Ordinal);
            var playbooks = new JsonObject(); var subjects = new JsonObject();
            foreach (var item in sorted)
            {
                playbooks[item.Id] = item.Playbook.DeepClone();
                subjects[item.Id] = Copy(catalog["subjects"]![item.Id]);
            }
            var ids = chunk.Select(i => i.Id).ToArray();
            var identity = string.Join('\0', fingerprint, scope, kind, DebugLabel(first.Capability), string.Join('+', cwes),
                part.ToString(CultureInfo.InvariantCulture), string.Join('\0', ids), "triage-buckets-v3", WireJson(playbooks), contract);
            var subset = (JsonObject)header.DeepClone(); subset["subjects"] = subjects;
            var bundle = new JsonObject { ["identity_catalog"] = subset, ["schema_version"] = "1.0", ["bundle_fingerprint"] = EvidenceId.Hash("review-bundle-", identity),
                ["job_fingerprint"] = fingerprint };
            if (job["impact_scope"] != null) bundle["impact_scope"] = Copy(job["impact_scope"]);
            bundle["goal"] = "Decide whether every supplied Mehscan review candidate represents a real security issue in the shown repository context. Scanner evidence is a lead, not a verdict. Return exactly one decision for every review ID.";
            bundle["category"] = category.DeepClone(); bundle["part"] = part; bundle["part_count"] = parts;
            bundle["triage_contract"] = Copy(job["triage_contract"]); bundle["playbook_version"] = "triage-buckets-v3"; bundle["review_playbooks"] = playbooks;
            bundle["review_ids"] = JsonStrings(ids); bundle["review_kind"] = first.Path ? "security_path" : "observation";
            bundle["reviews"] = MapObjects(chunk.Select(i => (JsonObject)i.Review.DeepClone()));
            return bundle;
        }
        int Size(JsonNode node) => Encoding.UTF8.GetByteCount(WireJson(node));
        int envelope = Size(Make([], 9999, 9999));
        // Each additional item contributes one separator in each of four collections.
        var sizes = items.ToDictionary(i => i.Id, i => Size(Make([i], 9999, 9999)) - envelope);
        var chunks = new List<List<BundleItem>>();
        var current = new List<BundleItem>(); long currentSize = envelope;
        bool Fits(int n, long payload) => current.Count + n <= itemLimit && currentSize + payload + 4L * (n - (current.Count == 0 ? 1 : 0)) <= byteLimit;
        void Flush() { chunks.Add(current); current = []; currentSize = envelope; }
        IEnumerable<IEnumerable<BundleItem>> blocks = first.Path ? [items] : items.OrderBy(i => EvidencePath(i.Anchor), ChangedSnapshot.PathOrder)
            .ThenBy(i => Num(i.Anchor["location"]!["start"]!["byte_offset"])).ThenBy(i => i.Id, StringComparer.Ordinal).GroupBy(i => EvidencePath(i.Anchor));
        foreach (var block in blocks)
        {
            var file = block.ToArray();
            if (!first.Path && current.Count > 0 && file.Length <= itemLimit && !Fits(file.Length, file.Sum(i => (long)sizes[i.Id]))) Flush();
            foreach (var item in file)
            {
                int size = sizes[item.Id];
                Require(envelope + size <= byteLimit, $"Review {item.Id} exceeds --max-bytes {byteLimit}");
                if (current.Count > 0 && !Fits(1, size)) Flush();
                currentSize += size + (current.Count > 0 ? 4 : 0);
                current.Add(item);
            }
        }
        if (current.Count > 0) Flush();
        var result = new List<PackedBundle>();
        for (int n = 0; n < chunks.Count; n++)
        {
            var bundle = Make(chunks[n], n + 1, chunks.Count);
            string wire = WireJson(bundle), hash = Str(bundle["bundle_fingerprint"])!;
            string name = $"{scope}--{kind}--{first.Capability.Replace('_', '-')}--{cweSlug}--p{n + 1:D2}--{hash[^8..]}.json";
            var (context, repeated) = ContextBytes(chunks[n]);
            var entry = new JsonObject { ["filename"] = name, ["bundle_fingerprint"] = hash, ["category"] = category.DeepClone(), ["part"] = n + 1,
                ["part_count"] = chunks.Count, ["review_count"] = chunks[n].Count, ["input_bytes"] = Encoding.UTF8.GetByteCount(wire),
                ["context_text_bytes"] = context, ["repeated_context_text_bytes"] = repeated, ["review_ids"] = Copy(bundle["review_ids"]) };
            result.Add(new(name, wire, entry));
        }
        return result;
    }

    private static (long Total, long Repeated) ContextBytes(IEnumerable<BundleItem> items)
    {
        long total = 0, repeated = 0;
        var seen = new HashSet<string>();
        void Observe(string text) { int bytes = Encoding.UTF8.GetByteCount(text); total += bytes; if (!seen.Add(text)) repeated += bytes; }
        foreach (var item in items)
        {
            var review = item.Review;
            foreach (var fact in Objects(review["facts"])) Observe(Str(fact["excerpt"])!);
            if (review["review_basis"] is JsonObject basis && item.Path)
            {
                foreach (var part in new[] { basis["source"], basis["sink"] }.Concat(Objects(basis["protections"])))
                    if (part?["captures"] is JsonObject captures) foreach (var (_, text) in captures) Observe(Str(text)!);
            }
            else if (!item.Path)
                foreach (var evidence in Objects(review["evidence"]))
                    if (evidence["captures"] is JsonObject captures) foreach (var (_, capture) in captures) Observe(Str(capture!["text"])!);
        }
        return (total, repeated);
    }
}
