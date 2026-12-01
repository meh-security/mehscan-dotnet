using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Mehscan.Turso;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static JsonObject StagePublication(string replica, string remote, string label, Dictionary<string, string> options)
    {
        ValidateRemote(remote);
        Require(!string.IsNullOrWhiteSpace(label) && Encoding.UTF8.GetByteCount(label) <= 256, "Publisher label must be nonempty and at most 256 bytes");
        var input = LoadPublication(options);
        string key = Str(input.Snapshot.Repository["repository_key"])!;
        Require(!IsLocalFolderKey(key), "Memory sync requires a shared repository key");
        Require(input.Content["sharing"] == null, "Publish audience-bound reviews through the enrolled sharing service");
        var (assessments, dependencies, resolution) = SelectPublication(input, options.GetValueOrDefault("--resolution"));
        string id = resolution == null ? MemoryHash("mehscan-publication/v1", key, input.Batch, label) :
            "resolution:" + MemoryHash("mehscan-resolution/v1", key, input.Batch, label, resolution.DeepClone());
        replica = Path.GetFullPath(replica);
        foreach (string suffix in new[] { "", ".lock", "-info", "-wal", "-shm", "-journal" }) CheckStore(input.Root, replica + suffix);
        using var guard = AcquireStoreLock(replica + ".lock");
        BindReplica(input.Root, replica, remote, key, bootstrap: false);
        var state = StageBoundPublication(input, replica, remote, key, id, label, assessments, dependencies, resolution);
        if (state == PublicationStage.Published) RefreshBoundReplica(input.Root, replica, remote, key, initialize: false);
        return new() { ["status"] = "staged", ["publication"] = id, ["assessments"] = assessments.Length, ["reused"] = state != PublicationStage.Added };
    }

    private enum PublicationStage { Added, Local, Published }

    private static PublicationStage StageBoundPublication(PublicationInput input, string replica, string remote, string key,
        string id, string label, JsonObject[] assessments, JsonObject[] dependencies, JsonObject? resolution)
    {
        Require(File.Exists(replica + "-info"), "Missing replica metadata");
        var metadata = Read(replica + "-info");
        Require(Text(metadata, "version") == "v1" && Text(metadata, "remote_pull_protocol") == "pages" &&
            (!metadata.TryGetProperty("partial_bootstrap_server_revision", out var partial) || partial.ValueKind == JsonValueKind.Null),
            "Staging requires a full Turso page replica");
        using var db = TursoReplica.Open(replica);
        using var cmd = db.CreateCommand();
        Bind(cmd, "PRAGMA journal_mode");
        Require((string?)cmd.ExecuteScalar() == "wal", "Expected a Turso WAL replica");
        var schema = PublicationSchema(cmd, key);
        Require(schema.Count != 0, "Publication schema is uninitialized; run memory sync init and pull before staging");
        Bind(cmd, "SELECT version FROM turso_cdc_version WHERE table_name='turso_cdc'");
        Require((string?)cmd.ExecuteScalar() == "v2", "Unsupported Turso change capture version");
        string? bodyText = resolution == null ? null : WireJson(resolution);
        if (resolution != null)
        {
            Require(schema.Contains("review_resolutions"), "Shared resolutions require initialization on the upstream followed by pull");
            Bind(cmd, "SELECT body FROM review_resolutions WHERE publication_id=$p0", id);
            if (cmd.ExecuteScalar() is string existing)
            {
                Require(existing == bodyText, "Staged resolution content differs");
                return PublicationStage.Local;
            }
            using var session = CreateTursoSession(remote);
            var (current, _, initialized) = ReadPublishedContext(session, key, input.Snapshot, input.Stream, null, null);
            Require(initialized && current["resolution_enabled"]!.GetValue<bool>(), "Upstream shared resolution schema is unavailable");
            var published = Objects(current["publications"]).FirstOrDefault(p => Str(p["id"]) == id);
            var raw = session.Query([new("SELECT body FROM review_resolutions WHERE publication_id=?1", id)])[0];
            if (raw.GetArrayLength() != 0)
            {
                Require(published != null && Equals(TursoSession.Value(raw[0][0]), bodyText) && JsonNode.DeepEquals(published["resolution"], resolution) &&
                    !current["review_state"]!["unapplied_resolutions"]!.AsArray().Any(n => Str(n) == id), "Upstream resolution is incomplete or differs");
                return PublicationStage.Published;
            }
            else
            {
                var assessment = assessments[0];
                var finding = current["review_state"]!["findings"]![Str(assessment["subject_key"])!];
                Require(finding != null, "Resolution subject has no published decisions");
                var heads = Objects(finding!["current"]).ToArray();
                Require(heads.All(h => Str(h["assessment"]?["review_id"]) == Str(assessment["review_id"])) &&
                    heads.Select(h => Str(h["id"])).SequenceEqual(resolution["parents"]!.AsArray().Select(Str)), "Shared resolution parents changed; pull and review the current heads");
            }
        }
        using var tx = db.BeginTransaction();
        cmd.Transaction = tx;
        var changes = new TursoChangeLog(cmd);
        bool added = changes.Insert("assessment_batches", id, key, input.Snapshot.RepositoryId, input.Snapshot.Id, input.Snapshot.Inventory, input.Stream, label, Str(input.Content["attempt_status"]));
        if (input.PreparedInventory != null && schema.Contains("publication_lineage")) changes.Insert("publication_lineage", id, input.PreparedInventory);
        if (added)
        {
            StageAssessments(changes, id, input.Snapshot.Id, assessments, dependencies);
            if (bodyText != null) changes.Insert("review_resolutions", id, bodyText);
        }
        changes.Finish();
        tx.Commit();
        return added ? PublicationStage.Added : PublicationStage.Local;
    }

    private static PublicationInput LoadPublication(Dictionary<string, string> options)
    {
        string Required(string name) => options.TryGetValue(name, out var value) ? value : throw new ArgumentException($"Expected {name}");
        if (options.TryGetValue("--close-receipt", out string? path))
        {
            Require(!options.Keys.Any(k => k is "--inventory" or "--stream" or "--store" or "--batch" or "--repository-key"), "Close receipt already supplies publication inputs");
            var input = ClosedPublication(path, true);
            if (options.TryGetValue("--source-root", out var source)) Require(BoundRoot(source) == input.Root, "Publication checkout differs from the closed project");
            return input;
        }
        else
        {
            string root = BoundRoot(Required("--source-root"));
            var cache = BoundProjectInventory(root, Required("--inventory"), out var fingerprint);
            var snapshot = CaptureSources(root, cache, fingerprint);
            Require(Str(snapshot.Repository["repository_key"]) == Required("--repository-key"), "Memory sync inventory belongs to a different repository");
            string store = Path.GetFullPath(options.GetValueOrDefault("--store") ?? Path.Combine(StateFolder(snapshot.Repository), "review-memory.turso"));
            CheckStore(root, store);
            string stream = Required("--stream"), batch = Required("--batch");
            return new(root, snapshot, stream, batch, Str(cache["source_inputs"]?["prepared_inventory"]),
                ReadMemoryContext(root, store, snapshot, stream, batch, true, null, true));
        }
    }

    private static (JsonObject[] Assessments, JsonObject[] Dependencies, JsonObject? Resolution) SelectPublication(PublicationInput input, string? record)
    {
        var assessments = Objects(input.Content["assessments"]).ToArray();
        var dependencies = Objects(input.Content["file_dependencies"]).ToArray();
        JsonObject? resolution = null;
        if (record != null)
        {
            record = Path.GetFullPath(record);
            ProjectReceipt.Outside(input.Root, record);
            using var file = File.OpenRead(record);
            Require(file.Length <= 256 * 1024, "Resolution file exceeds 256 KiB");
            var body = JsonNode.Parse(file, documentOptions: new JsonDocumentOptions { AllowDuplicateProperties = false }) as JsonObject ??
                throw new InvalidDataException("Invalid resolution file");
            string? decision = ResolutionText(body["decision_id"]);
            assessments = assessments.Where(a => Str(a["decision_id"]) == decision).ToArray();
            Require(assessments.Length == 1, "Resolution decision is absent from the retained batch");
            dependencies = dependencies.Where(d => Str(d["decision_id"]) == decision).ToArray();
            var verified = dependencies.Where(d => Str(d["sha256"]) != null && Str(input.Snapshot.Files[Str(d["path"])!]) == Str(d["sha256"]));
            var candidate = new JsonObject { ["resolution"] = body, ["file_dependencies"] = MapObjects(verified.Select(d => (JsonObject)d.DeepClone())) };
            string[] parents = ResolutionParents(candidate, assessments[0]) ?? throw new InvalidDataException("Invalid resolution record or missing retained evidence bound to the current source");
            resolution = new() { ["decision_id"] = decision, ["parents"] = JsonStrings(parents.Order(StringComparer.Ordinal)), ["reviewer_kind"] = Copy(body["reviewer_kind"]) };
            if (body["reviewer_contract"] != null) resolution["reviewer_contract"] = Copy(body["reviewer_contract"]);
            resolution["rationale"] = Copy(body["rationale"]);
        }
        return (assessments, dependencies, resolution);
    }

    private static void StageAssessments(TursoChangeLog changes, string id, string snapshot, JsonObject[] assessments, JsonObject[] dependencies)
    {
        var ids = new Dictionary<string,string>(StringComparer.Ordinal);
        foreach (var a in assessments)
        {
            string aid = Str(a["id"])!;
            ids.Add(Str(a["decision_id"])!, aid);
            if (changes.Insert("assessments", aid, Str(a["decision_id"]), Str(a["review_id"]), Str(a["subject_key"]), Str(a["basis_fingerprint"]),
                Str(a["response_fingerprint"]), Str(a["verdict"]), Str(a["confidence"]), Str(a["summary"])))
            {
                long ordinal = 0;
                foreach (var q in Objects(a["questions"])) changes.Insert("assessment_questions", aid, Str(q["kind"]), ordinal++, Str(q["text"]));
                foreach (var e in Objects(a["evidence"])) changes.Insert("assessment_evidence", aid, Str(e["kind"]), Str(e["reference"]), Str(e["path"]),
                    (long)e["start_line"]!, (long)e["end_line"]!, (long)e["start_byte"]!, (long)e["end_byte"]!, Str(e["excerpt_sha256"]));
            }
            changes.Insert("batch_assessments", id, aid);
        }
        foreach (var dep in dependencies)
        {
            changes.Insert("published_inputs", snapshot, Str(dep["path"]), Str(dep["sha256"]));
            changes.Insert("published_file_dependencies", id, ids[Str(dep["decision_id"])!], snapshot, Str(dep["role"]), Str(dep["path"]));
        }
    }
}
