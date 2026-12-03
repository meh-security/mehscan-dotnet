using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private const string ModelTable = "review_threat_model_revisions";

    internal static JsonObject ThreatModelOperation(string root, string inventory, string? store, string? input, string? model, string? revision)
    {
        Require(revision == null || model != null, "--revision requires --model");
        root = BoundRoot(root);
        var cache = BoundProjectInventory(root, inventory, out var fingerprint);
        var snapshot = CaptureSources(root, cache, fingerprint);
        byte[]? bytes = input == null ? null : ReadIntakeBytes(input, "Threat model", MaxIntakeBytes);
        using var document = bytes == null ? null : ParseIntake(bytes);
        var draft = document?.RootElement;
        if (draft is {} value) ValidateThreatModel(value, Str(snapshot.Repository["repository_key"])!);

        using var guard = LockKnowledgeStore(root, snapshot.Repository, ref store);
        CheckStore(root, store!);
        bool exists = File.Exists(store);
        if (input == null && !exists) return EmptyModels(revision);
        var sources = new IntakeSources(root, snapshot);
        var artifacts = draft == null || exists ? null : ModelArtifacts(sources, input!, draft.Value, bytes!.Length);
        try
        {
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = store, Pooling = false, ForeignKeys = true,
                Mode = input == null ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWriteCreate
            }.ToString());
            db.Open();
            using var transaction = db.BeginTransaction(deferred: input == null);
            using var cmd = db.CreateCommand();
            cmd.Transaction = transaction;
            SharingBinding(cmd, snapshot.Repository);
            if (draft == null) return ListModels(cmd, snapshot, model, revision);

            var receipt = SaveModel(cmd, snapshot, sources, input!, bytes!, draft.Value, artifacts);
            transaction.Commit();
            return receipt;
        }
        catch (SqliteException e) { throw new InvalidDataException($"Local model database: {e.Message}", e); }
    }

    private sealed record SavedModel(byte[] Bytes, string Digest, string Source);

    private static SavedModel? ReadModelRevision(SqliteCommand cmd, string repository, string model, string? revision)
    {
        Bind(cmd, """
            SELECT original,sha256,source_fingerprint FROM review_threat_model_revisions
            WHERE repository_id=$p0 AND model_id=$p1 AND (revision=$p2 OR ($p2 IS NULL AND is_head=1))
            """, repository, model, revision);
        using var rows = cmd.ExecuteReader();
        if (!rows.Read()) return null;
        var saved = new SavedModel((byte[])rows.GetValue(0), rows.GetString(1), rows.GetString(2));
        Require(Sha256(saved.Bytes) == saved.Digest, "Stored threat model no longer matches its digest");
        return saved;
    }

    private static JsonObject SaveModel(SqliteCommand cmd, LocalSnapshot snapshot, IntakeSources sources, string input,
        byte[] bytes, JsonElement draft, Dictionary<string, byte[]>? artifacts, string? evidenceDirectory = null)
    {
        string repository = snapshot.RepositoryId, model = Text(draft, "model_id"), revision = Text(draft, "revision");
        string digest = Sha256(bytes);
        bool hasModels = HasMemoryTable(cmd, ModelTable);
        if (hasModels && ReadModelRevision(cmd, repository, model, revision) is {} replay)
        {
            Require(replay.Digest == digest, "Threat model revision already exists with different bytes");
            return ModelReceipt(replay, draft, snapshot, false);
        }
        var head = hasModels ? ReadModelRevision(cmd, repository, model, null) : null;
        using var previous = head == null ? null : ParseIntake(head.Bytes);
        Require(ModelNullableText(draft, "parent_revision") == (previous == null ? null : Text(previous.RootElement, "revision")),
            "Threat model parent revision changed. Read the current head and retry.");
        var checks = NewCheckRevisions(previous?.RootElement, draft);
        artifacts ??= ModelArtifacts(sources, input, draft, bytes.Length, evidenceDirectory,
            hasModels ? digest => ModelDeploymentArtifact(cmd, repository, digest) : null);
        InstallSchema(cmd);
        InstallMemorySql(cmd, "models");
        foreach (var reference in Array(draft, "evidence"))
        {
            if (Text(reference, "artifact") != "source" || reference.TryGetProperty("withdrawn", out var withdrawn) && withdrawn.GetBoolean()) continue;
            string file = Text(reference, "path");
            int first = checked((int)Number(reference, "first_line")), last = checked((int)Number(reference, "last_line"));
            var range = sources.RangeDigest(file, first, last) ?? throw new InvalidDataException($"Threat model citation changed while reading '{file}'");
            Execute(cmd, "INSERT INTO review_threat_model_source_ranges VALUES ($p0,$p1,$p2,$p3,$p4) ON CONFLICT DO NOTHING",
                repository, Text(reference, "sha256"), first.ToString(System.Globalization.CultureInfo.InvariantCulture),
                last.ToString(System.Globalization.CultureInfo.InvariantCulture), range);
        }
        foreach (var check in checks)
        {
            int inserted = Execute(cmd, """
                INSERT INTO review_threat_check_revisions VALUES ($p0,$p1,$p2,$p3) ON CONFLICT DO NOTHING
                """, repository, model, Text(check, "id"), Text(check, "revision"));
            Require(inserted == 1, "Threat model check revision already exists");
        }
        foreach (var (key, data) in artifacts)
        {
            Bind(cmd, """
                INSERT INTO review_threat_model_artifacts VALUES ($p0,$p1,$original) ON CONFLICT DO NOTHING
                """, repository, key);
            cmd.Parameters.AddWithValue("$original", data);
            cmd.ExecuteNonQuery();
        }
        Execute(cmd, "UPDATE review_threat_model_revisions SET is_head=0 WHERE repository_id=$p0 AND model_id=$p1 AND is_head=1",
            repository, model);
        Bind(cmd, """
            INSERT INTO review_threat_model_revisions VALUES ($p0,$p1,$p2,$p3,$p4,$p5,$original,1)
            """, repository, model, revision, ModelNullableText(draft, "parent_revision"), digest, snapshot.Source);
        cmd.Parameters.AddWithValue("$original", bytes);
        cmd.ExecuteNonQuery();
        return ModelReceipt(new(bytes, digest, snapshot.Source), draft, snapshot, true);
    }

    private static JsonElement[] NewCheckRevisions(JsonElement? parent, JsonElement draft)
    {
        var existing = parent is {} p ? ModelRows(p, "checks") : new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        var changed = new List<JsonElement>();
        foreach (var check in Array(draft, "checks"))
        {
            string id = Text(check, "id");
            bool found = existing.TryGetValue(id, out var previous);
            if (found && Text(previous, "revision") == Text(check, "revision"))
            {
                Require(JsonElement.DeepEquals(previous, check), $"Threat model check '{id}' changed without a new revision");
                continue;
            }
            Require(ModelNullableText(check, "parent_revision") == (found ? Text(previous, "revision") : null),
                $"Threat model check '{id}' has a mismatched parent revision");
            changed.Add(check);
        }
        return changed.ToArray();
    }

    private static JsonObject EmptyModels(string? revision)
    {
        Require(revision == null, "Unknown threat model revision in this repository");
        return new() { ["models"] = new JsonArray() };
    }

    private static JsonObject ListModels(SqliteCommand cmd, LocalSnapshot snapshot, string? model, string? revision)
    {
        if (!HasMemoryTable(cmd, ModelTable)) return EmptyModels(revision);
        if (revision != null)
        {
            var saved = ReadModelRevision(cmd, snapshot.RepositoryId, model!, revision) ??
                throw new InvalidDataException("Unknown threat model revision in this repository");
            using var document = ParseIntake(saved.Bytes);
            return ModelReceipt(saved, document.RootElement, snapshot, null);
        }
        Bind(cmd, """
            SELECT model_id,revision,parent_revision,sha256,source_fingerprint,is_head
            FROM review_threat_model_revisions WHERE repository_id=$p0
                AND (model_id=$p1 OR ($p1 IS NULL AND is_head=1)) ORDER BY model_id,revision
            """, snapshot.RepositoryId, model);
        var models = new JsonArray();
        using var rows = cmd.ExecuteReader();
        while (rows.Read())
            models.Add((JsonNode)new JsonObject
            {
                ["model_id"] = rows.GetString(0), ["revision"] = rows.GetString(1),
                ["parent_revision"] = rows.IsDBNull(2) ? null : rows.GetString(2), ["artifact_sha256"] = rows.GetString(3),
                ["source_matches_current_inventory"] = rows.GetString(4) == snapshot.Source, ["is_head"] = rows.GetInt64(5) == 1
            });
        return new() { ["models"] = models };
    }

    private static JsonObject ModelReceipt(SavedModel saved, JsonElement draft, LocalSnapshot snapshot, bool? changed)
    {
        var receipt = new JsonObject { ["schema_version"] = 1, ["artifact_sha256"] = saved.Digest,
            ["source_fingerprint"] = saved.Source, ["source_matches_current_inventory"] = saved.Source == snapshot.Source,
            ["model"] = JsonNode.Parse(draft.GetRawText()) };
        if (changed.HasValue) receipt["changed"] = changed.Value;
        return receipt;
    }

    private static byte[]? ModelDeploymentArtifact(SqliteCommand cmd, string repository, string digest)
    {
        Bind(cmd, "SELECT original FROM review_threat_model_artifacts WHERE repository_id=$p0 AND sha256=$p1", repository, digest);
        return cmd.ExecuteScalar() as byte[];
    }
}
