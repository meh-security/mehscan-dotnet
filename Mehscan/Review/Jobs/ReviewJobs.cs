using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed class ReviewJobInputs
    {
        internal required string Root;
        internal Dictionary<string, string> EmbeddedLanguages { get; } = [];
        internal Dictionary<string, SourceFile> Files = [];
        internal Lazy<KotlinDocument.ReviewProject> Kotlin = null!;
        internal Dictionary<string, JsonObject> Evidence = [];
        internal readonly Dictionary<string, JsonObject> Paths = [];
        internal int Recognized, Excluded;
        internal ReviewBuildProfile? Profile;
    }

    public static JsonObject BuildJobs(string root, int limit, int offset, int context, bool material, string? key, string? sourceKey, bool tasks) =>
        BuildJobs(root, limit, offset, context, material, key, sourceKey, tasks, out _);

    private static JsonObject BuildJobs(string root, int? limit, int offset, int context, bool material, string? key, string? sourceKey, bool tasks, out string sourceFingerprint, JobSelection? selection = null, ReviewBuildProfile? profile = null)
    {
        Require((limit is null or >= 1 and <= 100) && context is >= 0 and <= 100 && offset >= 0, "Review limit must be 1–100, context 0–100, and offset nonnegative");
        root = BoundRoot(root);
        ValidateRepositoryKeys(key, sourceKey);
        var inputs = new ReviewJobInputs { Root = root, Profile = profile };
        JsonObject cache;
        if (selection == null) cache = InitialInventory(root, material, null, null, null, out _, inputs);
        else
        {
            material = Flag(selection.Cache["include_review_material"]);
            var files = new Repository(root).Discover().ToDictionary(f => f.Relative);
            var identity = SourceCatalog(root, files.Values, null, null, out var currentSource);
            Require(currentSource == Str(selection.Cache["source_fingerprint"]), "Inventory sources changed while selecting reviews");
            profile?.Finish("source_load");
            var scanResult = selection.Cache["scan"]!.AsObject();
            cache = new JsonObject { ["source_fingerprint"] = currentSource, ["identity_catalog"] = identity };
            BuildReviewEntries(files, scanResult, identity, cache, material, inputs,
                checked((int)Num(selection.Cache["marker_admission"]!["page"])!.Value), selection.Cache["identity_catalog"]!["subjects"]!.AsObject());
            cache["scan"] = scanResult.DeepClone();
            cache["identity_catalog"] = FindingContract.ReadInventory(JsonSerializer.SerializeToElement(identity, OutputContext.Default.JsonObject), "ReviewIdentityCatalog");
        }
        profile?.Finish("context_admission");
        sourceFingerprint = Str(cache["source_fingerprint"])!;
        var entries = cache["entries"]!.AsArray();
        int pageLimit = limit ?? Math.Max(1, selection?.Ids.Count ?? entries.Count);
        Require(offset <= entries.Count, $"Review offset {offset} exceeds total review count {entries.Count}");
        var catalog = cache["identity_catalog"]!.AsObject();
        var subjects = catalog["subjects"]!.AsObject();
        var scan = cache["scan"]!.AsObject();
        var pathReviews = new List<JsonObject>();
        var observations = new List<JsonObject>();
        var ids = new HashSet<string>();
        var renderer = new JobRenderer(inputs, context);
        profile?.Finish("observation_index");
        foreach (var entry in Objects(entries).Where(e => selection == null || selection.Ids.Contains(Str(e["review_id"])!)).Skip(offset).Take(pageLimit))
        {
            string id = Str(entry["review_id"])!;
            ids.Add(id);
            if (inputs.Paths.TryGetValue(id, out var candidate))
            {
                pathReviews.Add(renderer.PathReview(id, candidate));
                profile?.Finish("path_reviews");
            }
            else
                observations.Add(renderer.Observation(id, inputs.Evidence[Str(subjects[id]!["anchor_id"])!]));
        }
        foreach (string id in subjects.Select(p => p.Key).Where(id => !ids.Contains(id)).ToArray()) subjects.Remove(id);
        int returned = pathReviews.Count + observations.Count;
        Require(selection == null || ids.SetEquals(selection.Ids), "Inventory IDs no longer match current admission");
        string fingerprint = JobFingerprint(pathReviews, observations, context, offset, material, catalog, scan["impact_scope"]);
        if (selection != null)
        {
            var repo = selection.Cache["identity_catalog"]!["repository"]!;
            key = Str(repo["repository_key"]); sourceKey = Str(repo["source_repository_key"]);
            ValidateRepositoryKeys(key, sourceKey);
        }
        if (selection != null || key != null || sourceKey != null)
        {
            var repository = new JsonObject();
            if (key != null) repository["repository_key"] = key;
            if (sourceKey != null) repository["source_repository_key"] = sourceKey;
            repository["path_prefix"] = Copy(catalog["repository"]!["path_prefix"]);
            catalog["repository"] = repository;
            foreach (var (_, node) in subjects)
            {
                var subject = node!;
                subject["occurrence"]!["repository_key"] = key;
                if (Str(subject["continuity"]) is "unscoped" or "structural") subject["continuity"] = key == null ? "unscoped" : "structural";
                string occurrence = IdentityHash("mehscanFinding/v2", subject["occurrence"]!);
                subject["occurrence_key"] = occurrence;
                subject["subject_key"] = IdentityHash("mehscanSubject/v1", new JsonArray((JsonNode)occurrence, Copy(subject["relationship_scope"])));
            }
            if (selection != null)
            {
                var saved = selection.Cache["identity_catalog"]!["subjects"]!;
                Require(subjects.All(p => JsonNode.DeepEquals(p.Value, saved[p.Key])), "Inventory identity differs from current source");
                catalog.Insert(catalog.IndexOf("subjects"), "inventory_input_fingerprint", (JsonNode)selection.Fingerprint);
            }
            fingerprint = BindJobHash(fingerprint, catalog);
        }
        Require(RepositoryFingerprint(root) == Str(cache["source_fingerprint"]), "Source changed while building review jobs");
        bool more = selection == null && offset + returned < entries.Count;
        if (tasks)
        {
            var payload = new JsonArray();
            foreach (var review in pathReviews.Concat(observations))
                payload.Add((JsonNode)new JsonObject { ["schema_version"] = "1.3", ["job_fingerprint"] = fingerprint, ["review_id"] = Copy(review["id"]),
                    ["sequence"] = payload.Count, ["page_size"] = returned, ["triage_contract"] = Copy(TriageContract.Value),
                    ["review_kind"] = review["candidate"] != null ? "security_path" : "observation", ["review"] = review });
            var page = new JsonObject { ["schema_version"] = "1.3", ["root"] = ".", ["operation"] = "build_path_review_tasks", ["job_fingerprint"] = fingerprint,
                ["offset"] = offset, ["total_reviews"] = entries.Count };
            if (more) page["next_offset"] = offset + returned;
            page["tasks"] = payload;
            return page;
        }
        var readiness = pathReviews.Concat(observations).ToLookup(r => Str(r["investigation"]!["readiness"]));
        var coverage = new JsonObject { ["recognized_boundary_count"] = inputs.Recognized, ["admitted_review_count"] = entries.Count, ["returned_review_count"] = returned,
            ["assessment_review_count"] = readiness["assessment"].Count(), ["investigation_ready_review_count"] = readiness["investigation"].Count(),
            ["blocked_review_count"] = readiness["blocked"].Count(), ["admission_audit"] = Copy(cache["admission_audit"]), ["marker_admission"] = Copy(cache["marker_admission"]) };
        var job = new JsonObject { ["identity_catalog"] = catalog.DeepClone(), ["schema_version"] = "2.1", ["root"] = ".", ["operation"] = "build_path_review_jobs",
            ["fingerprint"] = fingerprint, ["triage_contract"] = Copy(TriageContract.Value), ["context_lines"] = context, ["max_reviews"] = pageLimit, ["offset"] = offset,
            ["total_reviews"] = entries.Count };
        if (more) job["next_offset"] = offset + returned;
        if (selection != null) job["operation"] = "build_selected_review_jobs";
        if (scan["impact_scope"] != null) job["impact_scope"] = Copy(scan["impact_scope"]);
        job["include_review_material"] = material;
        job["review_material_excluded"] = inputs.Excluded;
        job["truncated"] = more;
        job["reviews"] = MapObjects(pathReviews);
        if (observations.Count > 0) job["observation_reviews"] = MapObjects(observations);
        job["review_coverage"] = coverage;
        job["coverage"] = Copy(scan["coverage"]);
        if (scan["diagnostics"] is JsonArray {Count: > 0}) job["diagnostics"] = Copy(scan["diagnostics"]);
        profile?.Finish("finalization");
        return job;
    }

    private static string BindJobHash(string hash, JsonObject catalog) =>
        IdentityHash("path-reviewpack-identity/v1", new JsonArray((JsonNode)hash, Copy(catalog)));

    private static string JobFingerprint(List<JsonObject> paths, List<JsonObject> observations, int context, int offset, bool material, JsonObject catalog, JsonNode? impactScope)
    {
        ulong hash = 0xcbf29ce484222325;
        void Add(string value)
        {
            foreach (byte b in Encoding.UTF8.GetBytes(value)) hash = unchecked((hash ^ b) * 0x100000001b3);
            hash = unchecked((hash ^ 0xff) * 0x100000001b3);
        }
        Add(context.ToString(CultureInfo.InvariantCulture));
        Add(offset.ToString(CultureInfo.InvariantCulture));
        Add(material ? "all" : "production");
        foreach (var (_, list) in TriageContract.Value.AsObject())
            foreach (var item in list!.AsArray()) Add(Str(item)!);
        foreach (var review in paths.Concat(observations))
        {
            bool path = review["candidate"] is JsonObject;
            if (review["candidate"] is JsonObject candidate)
            {
                Add(WireJson(candidate));
                Add(Str(review["id"])!); Add(Str(candidate["id"])!); Add(Str(candidate["title"])!); Add(DebugLabel(Str(candidate["state"])!));
                foreach (string cwe in Words(candidate, "cwe_candidates")) Add(cwe);
            }
            else
            {
                Add(Str(review["id"])!); Add(Str(review["title"])!);
                foreach (string id in Words(review, "anchor_evidence_ids")) Add(id);
                foreach (var e in Objects(review["evidence"])) { Add(WireJson(e)); Add(Str(e["id"])!); Add(Str(e["rule_id"])!); }
            }
            foreach (string key in new[] { "review_basis", "decision_facts", "investigation", "truncation" })
                if (review[key] is {} obj) Add(WireJson(obj));
            foreach (var fact in Objects(review["facts"]))
            {
                var loc = fact["location"]!;
                Add(Str(fact["role"])!); Add(Str(fact["symbol"])!); Add(Str(loc["path"])!);
                Add(loc["start"]!["byte_offset"]!.ToString()); Add(loc["end"]!["byte_offset"]!.ToString()); Add(Str(fact["excerpt"])!);
                if (path) Add(Str(fact["evidence_id"]) ?? "<null>");
            }
            foreach (string q in Words(review, "open_questions")) Add(q);
        }
        string result = $"path-reviewpack-{hash:x16}";
        if (impactScope != null) result = "path-reviewpack-scoped-" + Digest(WireJson(new JsonArray((JsonNode)result, Copy(impactScope))));
        return BindJobHash(result, catalog);
    }
}
