using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Microsoft.Win32.SafeHandles;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static bool TemporaryMemory(string? mode, string? store) => mode switch
    {
        null or "persistent" => false,
        "temporary" when store == null => true,
        _ => throw new ArgumentException("Expected persistent or temporary memory mode. Temporary mode requires an implicit memory store.")
    };

    private static SafeFileHandle LockKnowledgeStore(string root, JsonNode repository, ref string? store)
    {
        store = Path.GetFullPath(store ?? Path.Combine(StateFolder(repository), "review-memory.turso"));
        CheckStore(root, store);
        CheckStore(root, store + ".lock");
        PrivateDirectory(Path.GetDirectoryName(store)!);
        return AcquireStoreLock(store + ".lock");
    }

    private static bool HasMemoryTable(SqliteCommand cmd, string table)
    {
        Bind(cmd, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=$p0", table);
        return cmd.ExecuteScalar() != null;
    }

    private static JsonObject? SharingBinding(SqliteCommand cmd, JsonNode? repository = null)
    {
        if (!HasMemoryTable(cmd, "review_sharing")) return null;
        Bind(cmd, "SELECT enrollment,database_id FROM review_sharing WHERE singleton=1");
        using var row = cmd.ExecuteReader();
        if (!row.Read()) return null;
        string enrollment = row.GetString(0), db = row.GetString(1);
        var binding = new JsonObject { ["enrollment"] = enrollment, ["database_id"] = db };
        if (repository == null) return binding;
        string repo = Str(repository["repository_key"])!;
        const string prefix = "github.com/repositories/";
        string id = repo.StartsWith(prefix, StringComparison.Ordinal) ? repo[prefix.Length..] : "";
        string audience = enrollment.StartsWith(repo + "/", StringComparison.Ordinal) ? enrollment[(repo.Length + 1)..] : "";
        Require(id.Length is > 0 and <= 20 && id[0] != '0' && id.All(char.IsAsciiDigit) &&
            (repository["source_repository_key"] == null || Str(repository["source_repository_key"]) == repo) &&
            audience.Length is > 0 and <= 63 && audience[0] != '-' && audience.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-') &&
            db.Length > 0 && System.Text.Encoding.UTF8.GetByteCount(db) <= 128 && !db.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)), "Invalid sharing enrollment");
        return binding;
    }

    private static bool RequiresWorkPackage(string root, string store, JsonObject cache, string input, JsonArray records)
    {
        CheckStore(root, store);
        if (!File.Exists(store)) return false;
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = store, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        db.Open();
        using var tx = db.BeginTransaction(deferred: true);
        using var cmd = db.CreateCommand();
        cmd.Transaction = tx;
        if (SharingBinding(cmd) != null) return true;
        if (!HasMemoryTable(cmd, "review_knowledge")) return false;
        var snapshot = CaptureSources(root, cache, input);
        var now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Bind(cmd, "SELECT revision_json FROM review_knowledge WHERE repository_id=$p0 AND is_head=1", snapshot.RepositoryId);
        using var rows = cmd.ExecuteReader();
        while (rows.Read())
        {
            var revision = JsonNode.Parse(rows.GetString(0))?.AsObject() ?? throw new InvalidDataException("Invalid knowledge revision");
            var scope = revision["scope"]?.AsObject() ?? throw new InvalidDataException("Missing knowledge scope");
            if (Str(revision["author"]) == "mehscan:review" || !UsableKnowledge(revision, snapshot, now)) continue;
            if (records.Any(r => KnowledgeApplies(scope, r!["identity"]!))) return true;
        }
        return false;
    }

    private static bool UsableKnowledge(JsonObject revision, LocalSnapshot snapshot, ulong now)
    {
        var sources = revision["source_sha256"]?.AsObject() ?? throw new InvalidDataException("Missing knowledge source hashes");
        return !Flag(revision["withdrawn"]) && !(Num(revision["expires_at"]) <= now) &&
            sources.All(p => snapshot.Files.ContainsKey(p.Key) && JsonNode.DeepEquals(snapshot.Files[p.Key], p.Value));
    }

    private static bool KnowledgeApplies(JsonObject scope, JsonNode identity)
    {
        if (Str(scope["subject_key"]) is { } subject) return Str(identity["subject_key"]) == subject;
        if (Str(scope["path"]) is not { } path) return true;
        bool Matches(JsonNode? location) => Str(location?["path"]) is { } file && (file == path || file.StartsWith(path + "/", StringComparison.Ordinal));
        var relationship = identity["relationship_scope"];
        return Matches(identity["occurrence"]?["operation"]) || Str(relationship?["kind"]) == "source_to_operation" && Matches(relationship?["source"]);
    }
}
