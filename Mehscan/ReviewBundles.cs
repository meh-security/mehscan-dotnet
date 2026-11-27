using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal sealed record BundleList(string BundleFingerprint, int ReviewCount, string[] ReviewIds);
internal sealed record RunInfo(string JobFingerprint, int ReviewCount, ulong BundleCount, ulong MaxInputBytes, ulong MaxReviewsPerBundle);
internal sealed record BundleDiff(string SchemaVersion, RunInfo Before, RunInfo After, bool ContractChanged, bool BundleLayoutChanged,
    string[] AddedReviewIds, string[] RemovedReviewIds, string[] ChangedReviewIds, int UnchangedReviewCount,
    string[] MembershipChangedAfterBundles, string[] ChangedAfterBundles, string RecommendedModelValidation, string Reason);

internal static partial class ReviewBundles
{
    private static JsonElement Read(string path)
    {
        using var stream = File.OpenRead(path);
        using var doc = JsonDocument.Parse(stream, new JsonDocumentOptions { MaxDepth = 128 });
        return doc.RootElement.Clone();
    }

    private static JsonElement Field(JsonElement value, string key) =>
        value.ValueKind == JsonValueKind.Object && value.TryGetProperty(key, out var found) ? found :
            throw new InvalidDataException($"Missing review artifact field '{key}'");

    private static JsonElement Typed(JsonElement value, string key, JsonValueKind kind)
    {
        var field = Field(value, key);
        return field.ValueKind == kind ? field : throw new InvalidDataException($"Expected {kind} for '{key}'");
    }

    private static string Text(JsonElement value, string key) => Typed(value, key, JsonValueKind.String).GetString()!;
    private static JsonElement.ArrayEnumerator Array(JsonElement value, string key) => Typed(value, key, JsonValueKind.Array).EnumerateArray();
    private static string[] Strings(JsonElement value, string key) => Array(value, key).Select(e => e.ValueKind == JsonValueKind.String
        ? e.GetString()! : throw new InvalidDataException($"Expected strings in '{key}'")).ToArray();
    private static ulong Number(JsonElement value, string key) => Typed(value, key, JsonValueKind.Number).TryGetUInt64(out var count)
        ? count : throw new InvalidDataException($"Expected an unsigned integer for '{key}'");

    private static void Category(JsonElement value)
    {
        var category = Field(value, "category");
        Text(category, "scope");
        Text(category, "review_kind");
        Text(category, "capability");
    }

    private static JsonElement Request(string path)
    {
        var bundle = Read(path);
        Text(bundle, "schema_version");
        Text(bundle, "job_fingerprint");
        Text(bundle, "bundle_fingerprint");
        Text(bundle, "goal");
        Text(bundle, "playbook_version");
        Number(bundle, "part");
        Number(bundle, "part_count");
        Category(bundle);
        var contract = Field(bundle, "triage_contract");
        foreach (string field in new[] { "response_fields", "decisions", "confidence_levels", "instructions" }) Strings(contract, field);
        var playbooks = Typed(bundle, "review_playbooks", JsonValueKind.Object);
        foreach (var book in playbooks.EnumerateObject())
        {
            Text(book.Value, "bucket");
            Text(book.Value, "mode");
        }
        string kind = Text(bundle, "review_kind");
        if (kind is not ("security_path" or "observation")) throw new InvalidDataException("Unknown bundle review kind");
        foreach (var review in Array(bundle, "reviews"))
        {
            Text(review, "id");
            Array(review, "facts");
            if (kind == "security_path") Typed(review, "candidate", JsonValueKind.Object);
            else
            {
                Text(review, "title");
                Strings(review, "anchor_evidence_ids");
                Array(review, "evidence");
                Strings(review, "open_questions");
            }
        }
        return bundle;
    }

    public static BundleList List(string path)
    {
        var bundle = Request(path);
        string[] ids = Strings(bundle, "review_ids");
        return new(Text(bundle, "bundle_fingerprint"), ids.Length, ids);
    }

    public static JsonObject ResponseSchema(string path)
    {
        var bundle = Request(path);
        string[] ids = Strings(bundle, "review_ids");
        string fingerprint = Text(bundle, "bundle_fingerprint");
        var books = Field(bundle, "review_playbooks");
        if (Text(bundle, "schema_version") != "1.0" || Text(bundle, "playbook_version") != "triage-buckets-v3" ||
            ids.Any(id => !books.TryGetProperty(id, out _))) throw new InvalidDataException("unsupported or incomplete review bundle contract");
        if (ids.Length == 0 || fingerprint.Length == 0 || ids.Distinct().Count() != ids.Length)
            throw new InvalidDataException("bundle must contain a fingerprint and distinct review IDs");
        var reviews = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var review in Array(bundle, "reviews")) reviews.TryAdd(Text(review, "id"), review);
        var anchors = new JsonArray();
        var reviewIds = new JsonArray();
        bool isPath = Text(bundle, "review_kind") == "security_path";
        foreach (string id in ids)
        {
            if (!reviews.TryGetValue(id, out var review)) throw new InvalidDataException($"No review for {id}");
            string anchor = SelectedAnchor(review, isPath);
            anchors.Add((JsonNode)anchor);
            reviewIds.Add((JsonNode)id);
        }
        using var stream = typeof(ReviewBundles).Assembly.GetManifestResourceStream("review-response.schema.json")!;
        var schema = JsonNode.Parse(stream)!.AsObject();
        var properties = schema["properties"]!;
        properties["bundle_fingerprint"]!["const"] = fingerprint;
        var results = properties["results"]!;
        results["minItems"] = ids.Length;
        results["maxItems"] = ids.Length;
        var fields = results["items"]!["properties"]!;
        fields["review_id"]!["enum"] = reviewIds;
        fields["selected_anchor_id"]!["enum"] = anchors;
        return schema;
    }

    private static string SelectedAnchor(JsonElement review, bool isPath) => isPath
        ? Text(Field(Field(review, "candidate"), "sink"), "id")
        : ObservationAnchor(review) ?? throw new InvalidDataException($"Bundle has no selected anchor for {Text(review, "id")}");

    private static string? ObservationAnchor(JsonElement review)
    {
        var ids = Strings(review, "anchor_evidence_ids").ToHashSet(StringComparer.Ordinal);
        string? first = null;
        foreach (var evidence in Array(review, "evidence"))
        {
            string id = Text(evidence, "id");
            if (!ids.Contains(id)) continue;
            string kind = Text(evidence, "kind");
            if (kind == "sink") return id;
            if (kind is "sensitive_operation" or "security_configuration") first ??= id;
        }
        return first;
    }

    private sealed record Run(RunInfo Info, Dictionary<string, JsonElement> Reviews, Dictionary<string, string> Filenames,
        Dictionary<string, string[]> Memberships, string? Goal, JsonElement? Contract);

    private static Run ReadRun(string dir)
    {
        var manifest = Read(Path.Combine(dir, "manifest.json"));
        string fingerprint = Text(manifest, "job_fingerprint");
        Text(manifest, "schema_version");
        Text(manifest, "root");
        Text(manifest, "operation");
        var coverage = Field(manifest, "coverage");
        foreach (string kind in new[] { "discovered", "scanned", "ignored", "unsupported", "parse_failed" }) Number(coverage, kind);
        var reviews = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        var filenames = new Dictionary<string, string>(StringComparer.Ordinal);
        var memberships = new Dictionary<string, string[]>(StringComparer.Ordinal);
        string? goal = null;
        JsonElement? contract = null;
        string requests = ChangedPaths.Resolve(Path.GetFullPath(Path.Combine(dir, "requests")));
        foreach (var entry in Array(manifest, "bundles"))
        {
            string filename = Text(entry, "filename");
            Category(entry);
            foreach (string key in new[] { "part", "part_count", "review_count", "input_bytes" }) Number(entry, key);
            if (filename.Length == 0 || filename is "." or ".." || filename.AsSpan().ContainsAny("/\\:"))
                throw new InvalidDataException($"Invalid bundle filename '{filename}'");
            string file = ChangedPaths.Resolve(Path.Combine(requests, filename));
            ChangedPaths.Relative(requests, file);
            var bundle = Read(file);
            if (Text(bundle, "job_fingerprint") != fingerprint || Text(bundle, "bundle_fingerprint") != Text(entry, "bundle_fingerprint"))
                throw new InvalidDataException($"Bundle {filename} does not match its manifest identity");
            string bundleGoal = Text(bundle, "goal");
            var bundleContract = Field(bundle, "triage_contract");
            if (goal != null && goal != bundleGoal || contract is {} prior && !JsonElement.DeepEquals(prior, bundleContract))
                throw new InvalidDataException("Run contains inconsistent review goals or triage contracts");
            goal ??= bundleGoal;
            contract ??= bundleContract;
            var ids = Strings(entry, "review_ids");
            if (!ids.SequenceEqual(Strings(bundle, "review_ids")) || !memberships.TryAdd(filename, ids))
                throw new InvalidDataException($"Duplicate bundle or inconsistent review IDs in {filename}");
            int index = 0;
            foreach (var review in Array(bundle, "reviews"))
            {
                string id = Text(review, "id");
                if (index >= ids.Length || ids[index++] != id || !reviews.TryAdd(id, review))
                    throw new InvalidDataException($"Unexpected or repeated review ID {id} in {filename}");
                filenames.Add(id, filename);
            }
            if (index != ids.Length) throw new InvalidDataException($"Missing reviews in {filename}");
        }
        if ((ulong)reviews.Count != Number(manifest, "review_count")) throw new InvalidDataException("Run review count differs from its manifest");
        return new(new(fingerprint, reviews.Count, Number(manifest, "bundle_count"), Number(manifest, "max_input_bytes"),
            manifest.TryGetProperty("max_reviews_per_bundle", out _) ? Number(manifest, "max_reviews_per_bundle") : 0),
            reviews, filenames, memberships, goal, contract);
    }

    public static BundleDiff Diff(string before, string after)
    {
        var a = ReadRun(before);
        var b = ReadRun(after);
        var order = ChangedSnapshot.PathOrder;
        string[] added = b.Reviews.Keys.Except(a.Reviews.Keys).Order(order).ToArray();
        string[] removed = a.Reviews.Keys.Except(b.Reviews.Keys).Order(order).ToArray();
        string[] changed = a.Reviews.Keys.Where(id => b.Reviews.TryGetValue(id, out var item) &&
            !JsonElement.DeepEquals(a.Reviews[id], item)).Order(order).ToArray();
        bool contract = a.Goal != b.Goal || a.Contract.HasValue != b.Contract.HasValue ||
            a.Contract is {} left && !JsonElement.DeepEquals(left, b.Contract!.Value);
        bool layout = a.Info.MaxInputBytes != b.Info.MaxInputBytes || a.Info.MaxReviewsPerBundle != b.Info.MaxReviewsPerBundle;
        var previous = new HashSet<string[]>(a.Memberships.Values, MembershipComparer.Instance);
        string[] repacked = b.Memberships.Where(p => !previous.Contains(p.Value)).Select(p => p.Key).Order(order).ToArray();
        string[] targets = contract || layout ? b.Filenames.Values.Distinct().Order(order).ToArray() :
            added.Length + changed.Length == 0 ? [] : added.Concat(changed).Select(id => b.Filenames[id]).Union(repacked).Order(order).ToArray();
        string validation = contract || layout ? "full_pack" : targets.Length > 0 ? "changed_bundles" : "not_required";
        string reason = contract ? "The shared goal or triage contract changed." : layout ? "The model-visible bundle layout changed." :
            targets.Length > 0 ? "Only added or reviewer-visible changed reviews need targeted model validation." :
            removed.Length > 0 ? "Only review admission removed items; deterministic baselines are sufficient." : "Reviewer-visible review content is unchanged.";
        return new("1.0", a.Info, b.Info, contract, layout, added, removed, changed, a.Reviews.Count - removed.Length - changed.Length,
            repacked, targets, validation, reason);
    }

    private sealed class MembershipComparer : IEqualityComparer<string[]>
    {
        public static readonly MembershipComparer Instance = new();
        public bool Equals(string[]? x, string[]? y) => x.AsSpan().SequenceEqual(y);
        public int GetHashCode(string[] ids)
        {
            var hash = new HashCode();
            foreach (string id in ids) hash.Add(id, StringComparer.Ordinal);
            return hash.ToHashCode();
        }
    }
}
