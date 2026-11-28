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

    private static bool HasSharing(SqliteCommand cmd)
    {
        if (!HasMemoryTable(cmd, "review_sharing")) return false;
        Bind(cmd, "SELECT 1 FROM review_sharing WHERE singleton=1");
        return cmd.ExecuteScalar() != null;
    }

    private static void CheckManualKnowledge(string root, string store, JsonObject cache, string input, JsonArray records)
    {
        CheckStore(root, store);
        if (!File.Exists(store)) return;
        using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = store, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        db.Open();
        using var tx = db.BeginTransaction(deferred: true);
        using var cmd = db.CreateCommand();
        cmd.Transaction = tx;
        Require(!HasSharing(cmd), "Review with shared knowledge requires its exact work package");
        if (!HasMemoryTable(cmd, "review_knowledge")) return;
        var snapshot = CaptureSources(root, cache, input);
        var now = (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Bind(cmd, "SELECT revision_json FROM review_knowledge WHERE repository_id=$p0 AND is_head=1", snapshot.RepositoryId);
        using var rows = cmd.ExecuteReader();
        while (rows.Read())
        {
            var revision = JsonNode.Parse(rows.GetString(0))?.AsObject() ?? throw new InvalidDataException("Invalid knowledge revision");
            var scope = revision["scope"]?.AsObject() ?? throw new InvalidDataException("Missing knowledge scope");
            var sources = revision["source_sha256"]?.AsObject() ?? throw new InvalidDataException("Missing knowledge source hashes");
            if (Str(revision["author"]) == "mehscan:review" || Flag(revision["withdrawn"]) || Num(revision["expires_at"]) <= now ||
                !sources.All(p => snapshot.Files.ContainsKey(p.Key) && JsonNode.DeepEquals(snapshot.Files[p.Key], p.Value))) continue;
            Require(!records.Any(r => KnowledgeApplies(scope, r!["identity"]!)), "Review with applicable knowledge requires its exact work package");
        }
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
