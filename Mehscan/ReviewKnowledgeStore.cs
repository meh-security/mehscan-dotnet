using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static JsonObject KnowledgeOperation(string command, string root, string inventory, string? store, string? input, string? item,
        string? author, string? expected, bool history)
    {
        root = BoundRoot(root);
        var cache = BoundProjectInventory(root, inventory, out var fingerprint);
        var snapshot = CaptureSources(root, cache, fingerprint);
        var subjects = cache["identity_catalog"]!["subjects"]!.AsObject();
        var draft = input == null ? null : ReadKnowledgeDraft(root, input, snapshot, subjects);
        bool list = command == "memory-knowledge-list";
        if (!list && draft == null) Require(author != null && author != "mehscan:review", "Withdrawal requires the contributor author");
        using var guard = LockKnowledgeStore(root, snapshot.Repository, ref store);
        CheckStore(root, store!);
        if (list && !File.Exists(store)) return new() { ["items"] = new JsonArray() };
        Require(list || draft != null || File.Exists(store), "Unknown knowledge item");
        try
        {
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = store, Pooling = false, ForeignKeys = true,
                Mode = list ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWriteCreate }.ToString());
            db.Open();
            using var tx = db.BeginTransaction(deferred: list);
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            var sharing = SharingBinding(cmd, snapshot.Repository);
            if (list) return ListKnowledge(cmd, snapshot, item, history, sharing);
            InstallSchema(cmd);
            InstallMemorySql(cmd, "knowledge");
            var prior = KnowledgeHead(cmd, snapshot.RepositoryId, draft == null ? item! : Str(draft["item_id"])!);
            if (draft == null)
            {
                Require(prior != null && Str(prior["author"]) == author, "Unknown knowledge item or incorrect author");
                draft = prior!.DeepClone().AsObject();
                draft["revision_id"] = "";
                draft["parent_revision"] = expected;
                draft["withdrawn"] = true;
            }
            var (revision, changed) = PutKnowledge(cmd, snapshot.RepositoryId, draft, automatic: false);
            IEnumerable<string> affected = changed ? subjects.Where(p => KnowledgeApplies(revision["scope"]!.AsObject(), p.Value!) ||
                prior != null && KnowledgeApplies(prior["scope"]!.AsObject(), p.Value!)).Select(p => p.Key).Order(ChangedSnapshot.PathOrder) : [];
            var result = new JsonObject { ["revision"] = revision, ["changed"] = changed, ["affected_review_ids"] = ScanReport.Strings(affected) };
            tx.Commit();
            return result;
        }
        catch (SqliteException e) { throw new InvalidDataException($"Local knowledge database: {e.Message}", e); }
    }

    private static JsonObject ReadKnowledgeDraft(string root, string input, LocalSnapshot snapshot, JsonObject subjects)
    {
        ProjectReceipt.Outside(root, Path.GetFullPath(input));
        using var file = File.OpenRead(input);
        byte[] bytes = new byte[32769];
        int count = file.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
        Require(count < bytes.Length, "Knowledge input exceeds 32 KiB");
        using var doc = JsonDocument.Parse(bytes.AsMemory(0, count), new JsonDocumentOptions { AllowDuplicateProperties = false });
        var d = doc.RootElement;
        Require(d.ValueKind == JsonValueKind.Object && d.EnumerateObject().All(p => p.Name is "key" or "author" or "origin" or "statement" or
            "scope" or "source_paths" or "evidence" or "observed_at" or "expires_at" or "parent_revision"), "Invalid knowledge draft");
        string key = Text(d, "key"), author = Text(d, "author"), statement = Text(d, "statement"), origin = Text(d, "origin");
        static bool Valid(string text, int max) => !string.IsNullOrWhiteSpace(text) && Encoding.UTF8.GetByteCount(text) <= max && !text.Any(char.IsControl);
        Require(Valid(key, 256) && Valid(author, 256) && author != "mehscan:review" && Valid(statement, 2048) &&
            origin is "assertion" or "source_observation" or "inference", "Invalid knowledge key, contributor, statement or origin");
        var scope = new JsonObject();
        if (d.TryGetProperty("scope", out var sc))
        {
            Require(sc.ValueKind == JsonValueKind.Object && sc.EnumerateObject().All(p => p.Name is "path" or "subject_key" or "environment"), "Invalid knowledge scope");
            foreach (string field in new[] { "path", "subject_key", "environment" })
                if (sc.TryGetProperty(field, out var f) && f.ValueKind != JsonValueKind.Null) scope[field] = Text(sc, field);
        }
        if (Str(scope["path"]) is { } path)
            Require(snapshot.Files.Any(p => p.Key == path || p.Key.StartsWith(path + "/", StringComparison.Ordinal)), "Knowledge scope is outside this inventory");
        if (Str(scope["subject_key"]) is { } subject) Require(subjects.Any(p => Str(p.Value!["subject_key"]) == subject), "Unknown knowledge subject");
        ulong? Time(string k) => d.TryGetProperty(k, out var f) && f.ValueKind != JsonValueKind.Null ? Number(d, k) : null;
        ulong? observed = Time("observed_at"), expiry = Time("expires_at");
        Require((expiry == null || observed < expiry) && !(observed > (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds()) &&
            (Str(scope["environment"]) is not { } environment || Valid(environment, 128) && observed != null), "Invalid knowledge observation time or environment");
        string[] paths = d.TryGetProperty("source_paths", out _) ? Strings(d, "source_paths") : [];
        string[] evidence = d.TryGetProperty("evidence", out _) ? Strings(d, "evidence") : [];
        Require(paths.Length <= 8 && evidence.Length <= 8 && evidence.All(value => Valid(value, 512)) &&
            (origin != "source_observation" || paths.Length > 0), "Invalid knowledge sources or evidence");
        var sources = new JsonObject();
        foreach (string source in paths.Distinct().Order(ChangedSnapshot.PathOrder))
            sources[source] = Copy(snapshot.Files[source] ?? throw new InvalidDataException($"Knowledge source is outside inventory: {source}"));
        return new() { ["item_id"] = MemoryHash("review-knowledge-item/v1", snapshot.RepositoryId, author, key), ["revision_id"] = "",
            ["parent_revision"] = d.TryGetProperty("parent_revision", out var parent) && parent.ValueKind != JsonValueKind.Null ? Text(d, "parent_revision") : null,
            ["key"] = key, ["author"] = author, ["origin"] = origin, ["statement"] = statement, ["scope"] = scope, ["source_sha256"] = sources,
            ["evidence"] = ScanReport.Strings(evidence.Distinct().Order(ChangedSnapshot.PathOrder)), ["observed_at"] = observed, ["expires_at"] = expiry, ["withdrawn"] = false };
    }

    private static JsonObject? KnowledgeHead(SqliteCommand cmd, string repository, string item)
    {
        Bind(cmd, "SELECT revision_json FROM review_knowledge WHERE repository_id=$p0 AND item_id=$p1 AND is_head=1", repository, item);
        return cmd.ExecuteScalar() is string json ? JsonNode.Parse(json)!.AsObject() : null;
    }

    private static (JsonObject Revision, bool Changed) PutKnowledge(SqliteCommand cmd, string repository, JsonObject revision, bool automatic)
    {
        string item = Str(revision["item_id"])!;
        var head = KnowledgeHead(cmd, repository, item);
        if (head != null)
        {
            var comparison = revision.DeepClone().AsObject();
            comparison["revision_id"] = Copy(head["revision_id"]);
            comparison["parent_revision"] = Copy(head["parent_revision"]);
            if (automatic) comparison["evidence"] = Copy(head["evidence"]);
            if (JsonNode.DeepEquals(head, comparison) && (automatic || JsonNode.DeepEquals(revision["parent_revision"], head["parent_revision"]) ||
                JsonNode.DeepEquals(revision["parent_revision"], head["revision_id"]))) return (head, false);
            if (automatic) revision["parent_revision"] = Copy(head["revision_id"]);
        }
        Require(JsonNode.DeepEquals(revision["parent_revision"], head?["revision_id"]), "Knowledge revision changed. Read the current revision and retry.");
        revision["revision_id"] = MemoryHash("review-knowledge-revision/v1", Copy(revision));
        Execute(cmd, "UPDATE review_knowledge SET is_head=0 WHERE repository_id=$p0 AND item_id=$p1 AND is_head=1", repository, item);
        Execute(cmd, "INSERT INTO review_knowledge VALUES ($p0,$p1,$p2,$p3,1)", repository, item, Str(revision["revision_id"]), WireJson(revision));
        return (revision, true);
    }

    private static JsonObject ListKnowledge(SqliteCommand cmd, LocalSnapshot snapshot, string? item, bool history, JsonObject? sharing)
    {
        var items = new JsonArray();
        ulong now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        void Append(bool shared)
        {
            if (!HasMemoryTable(cmd, shared ? "shared_fact_revisions" : "review_knowledge")) return;
            if (shared)
                Bind(cmd, "SELECT revision_json FROM shared_fact_revisions WHERE (CAST($p0 AS INTEGER)=1 OR is_head=1) AND ($p1 IS NULL OR item_id=$p1) ORDER BY item_id,sequence",
                    history ? "1" : "0", item);
            else
                Bind(cmd, "SELECT revision_json FROM review_knowledge WHERE repository_id=$p0 AND (CAST($p1 AS INTEGER)=1 OR is_head=1) AND ($p2 IS NULL OR item_id=$p2) ORDER BY item_id,revision_id",
                    snapshot.RepositoryId, history ? "1" : "0", item);
            using var rows = cmd.ExecuteReader();
            while (rows.Read())
            {
                var revision = JsonNode.Parse(rows.GetString(0))!.AsObject();
                bool usable = UsableKnowledge(revision, snapshot, now);
                if (shared && Str(snapshot.Repository["path_prefix"])?.TrimEnd('/') is { Length: > 0 } prefix)
                {
                    var local = revision.DeepClone().AsObject();
                    string? path = Str(local["scope"]!["path"]);
                    var sources = local["source_sha256"]!.AsObject();
                    usable = (path == null || path == prefix || path.StartsWith(prefix + "/", StringComparison.Ordinal) || prefix.StartsWith(path + "/", StringComparison.Ordinal)) &&
                        sources.All(p => p.Key.StartsWith(prefix + "/", StringComparison.Ordinal));
                    if (usable)
                    {
                        local["source_sha256"] = new JsonObject(sources.Select(p => KeyValuePair.Create(p.Key[(prefix.Length + 1)..], Copy(p.Value))));
                        usable = UsableKnowledge(local, snapshot, now);
                    }
                }
                var entry = new JsonObject { ["applicable_to_current_source"] = usable, ["revision"] = revision };
                if (shared) entry["sharing"] = Copy(sharing);
                items.Add((JsonNode)entry);
            }
        }
        Append(false);
        if (sharing != null) Append(true);
        return new() { ["items"] = items };
    }
}
