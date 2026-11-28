using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static JsonObject SharedFacts(string root, string directory, string? store, string? input)
    {
        root = BoundRoot(root);
        var cache = FindingContract.ReadInventory(Read(Path.Combine(directory, "scan-cache.json")));
        var repo = cache["identity_catalog"]?["repository"] ?? throw new InvalidDataException("Missing repository identity");
        ValidateLocalFolder(root, Str(repo["repository_key"]) ?? throw new InvalidDataException("Missing repository key"));
        JsonElement? page = null;
        JsonObject? sharing = null;
        long after = 0;
        if (input != null)
        {
            ProjectReceipt.Outside(root, Path.GetFullPath(input));
            using var file = File.OpenRead(input);
            Require(file.Length <= 1024 * 1024, "Shared fact page exceeds 1 MiB");
            byte[] bytes = new byte[file.Length];
            file.ReadExactly(bytes);
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false });
            page = document.RootElement.Clone();
            ContractFields(page.Value, "sharing", "after", "facts");
            var audience = Typed(page.Value, "sharing", JsonValueKind.Object);
            ContractFields(audience, "enrollment", "database_id");
            sharing = new() { ["enrollment"] = Text(audience, "enrollment"), ["database_id"] = Text(audience, "database_id") };
            ValidateSharing(repo, sharing);
            after = Sequence(page.Value, "after");
            var events = Typed(page.Value, "facts", JsonValueKind.Array);
            Require(events.GetArrayLength() <= 64, "Shared fact page exceeds 64 events");
            long prev = after;
            foreach (var item in events.EnumerateArray())
            {
                long seq = Sequence(item, "seq");
                Require(seq > prev, "Shared fact events must follow the cursor in increasing order");
                prev = seq;
            }
        }
        using var guard = LockKnowledgeStore(root, repo, ref store);
        var emptyCursor = new JsonObject { ["after"] = 0L, ["event_id"] = null };
        if (page == null && !File.Exists(store)) return new() { ["status"] = "unbound", ["sharing"] = null, ["cursor"] = emptyCursor };
        try
        {
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = store, Pooling = false, ForeignKeys = true,
                Mode = page == null ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWriteCreate }.ToString());
            db.Open();
            using var tx = db.BeginTransaction(deferred: page == null);
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            JsonObject Cursor()
            {
                Bind(cmd, "SELECT sequence,revision_id FROM shared_fact_revisions ORDER BY sequence DESC LIMIT 1");
                using var rows = cmd.ExecuteReader();
                return rows.Read() ? new() { ["after"] = rows.GetInt64(0), ["event_id"] = rows.GetString(1) } : emptyCursor;
            }
            var pinned = SharingBinding(cmd, repo);
            if (page == null) return new() { ["status"] = pinned == null ? "unbound" : "bound", ["sharing"] = pinned, ["cursor"] = pinned == null ? emptyCursor : Cursor() };
            InstallSchema(cmd);
            InstallMemorySql(cmd, "sharing");
            if (pinned != null) Require(JsonNode.DeepEquals(pinned, sharing), "Memory store belongs to a different sharing audience");
            else
            {
                foreach (string table in new[] { "repositories", "review_knowledge" })
                    if (HasMemoryTable(cmd, table))
                    {
                        Bind(cmd, $"SELECT 1 FROM {table} LIMIT 1");
                        Require(cmd.ExecuteScalar() == null, "Initialize sharing with a dedicated local store before reviewing");
                    }
                Execute(cmd, "INSERT INTO review_sharing VALUES (1,$p0,$p1)", Str(sharing!["enrollment"]), Str(sharing["database_id"]));
            }
            var cursor = Cursor();
            if (cursor["after"]!.GetValue<long>() != after) return new() { ["status"] = "cursor_changed", ["sharing"] = pinned, ["cursor"] = cursor };
            var facts = Array(page.Value, "facts").ToArray();
            foreach (var fact in facts) ApplySharedEvent(cmd, fact);
            var updated = Cursor();
            tx.Commit();
            return new() { ["status"] = "imported", ["sharing"] = sharing, ["cursor"] = updated, ["imported"] = facts.Length };
        }
        catch (SqliteException e) { throw new InvalidDataException($"Local shared facts: {e.Message}", e); }
    }

    private static long Sequence(JsonElement obj, string field) => Typed(obj, field, JsonValueKind.Number).TryGetInt64(out long seq) && seq >= 0 ?
        seq : throw new InvalidDataException($"Invalid shared fact sequence {field}");

    private static void ApplySharedEvent(SqliteCommand cmd, JsonElement evt)
    {
        ContractFields(evt, "seq", "id", "actor", "payload");
        string id = Text(evt, "id"), actor = Text(evt, "actor");
        var row = Typed(evt, "payload", JsonValueKind.Object);
        ContractFields(row, "item_id", "revision_id", "parent_revision", "key", "author", "origin", "statement", "scope", "source_sha256", "evidence", "observed_at", "expires_at", "withdrawn");
        static bool Hash(string s) => s.Length == 64 && s.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f');
        static bool Relative(string s) => s.EnumerateRunes().Count() <= 1024 && !s.Any(c => c is '\\' or ':' or '\0') && s.Split('/').All(p => p is not ("" or "." or ".."));
        static bool Optional(JsonElement obj, string k) => obj.TryGetProperty(k, out var value) && value.ValueKind != JsonValueKind.Null;
        string item = Text(row, "item_id"), key = Text(row, "key"), statement = Text(row, "statement"), origin = Text(row, "origin");
        string? parent = Optional(row, "parent_revision") ? Text(row, "parent_revision") : null;
        var scope = Typed(row, "scope", JsonValueKind.Object);
        ContractFields(scope, "path", "subject_key", "environment");
        var scoped = new JsonObject();
        foreach (string name in new[] { "path", "subject_key", "environment" }) if (Optional(scope, name)) scoped[name] = Text(scope, name);
        var sources = PlanMap(row, "source_sha256");
        string[] evidence = Strings(row, "evidence");
        var withdraw = Field(row, "withdrawn");
        Require(withdraw.ValueKind is JsonValueKind.True or JsonValueKind.False, "Invalid shared withdrawal");
        bool withdrawn = withdraw.GetBoolean();
        Require(actor.StartsWith("user:", StringComparison.Ordinal) && actor.Length is > 5 and <= 101 && actor.AsSpan(5).IndexOfAnyExcept("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.@-") < 0 &&
            actor == Text(row, "author") && id == Text(row, "revision_id") && Hash(id) && Hash(item) && !string.IsNullOrWhiteSpace(key) && Encoding.UTF8.GetByteCount(key) <= 1024 &&
            !string.IsNullOrWhiteSpace(statement) && Encoding.UTF8.GetByteCount(statement) <= 8192 && (Str(scoped["path"]) is not {} path || Relative(path)) &&
            sources.Count <= 8 && evidence.Length <= 8 && sources.All(p => Relative(p.Key) && Hash(Str(p.Value)!)) &&
            origin is "assertion" or "inference" or "source_observation" && (origin != "source_observation" || sources.Count > 0), "Invalid shared fact identity, source scope or provenance");
        var revision = new JsonObject { ["item_id"] = item, ["revision_id"] = id, ["parent_revision"] = parent, ["key"] = key, ["author"] = actor,
            ["origin"] = origin, ["statement"] = statement, ["scope"] = scoped, ["source_sha256"] = sources, ["evidence"] = JsonStrings(evidence),
            ["observed_at"] = Optional(row, "observed_at") ? Number(row, "observed_at") : null,
            ["expires_at"] = Optional(row, "expires_at") ? Number(row, "expires_at") : null, ["withdrawn"] = withdrawn };
        Bind(cmd, "SELECT revision_json FROM shared_fact_revisions WHERE item_id=$p0 AND is_head=1", item);
        var current = cmd.ExecuteScalar() is string json ? JsonNode.Parse(json)!.AsObject() : null;
        Require(parent == Str(current?["revision_id"]) && (current == null || Str(current["author"]) == actor && Str(current["key"]) == key) &&
            (!withdrawn || current != null && !Flag(current["withdrawn"])), "Shared fact does not extend its current revision");
        if (withdrawn)
        {
            current!["parent_revision"] = parent;
            current["revision_id"] = id;
            current["withdrawn"] = true;
            Require(JsonNode.DeepEquals(current, revision), "Shared withdrawal changed the original fact");
        }
        Execute(cmd, "UPDATE shared_fact_revisions SET is_head=0 WHERE item_id=$p0 AND is_head=1", item);
        Execute(cmd, "INSERT INTO shared_fact_revisions VALUES ($p0,$p1,$p2,1,$p3)", Sequence(evt, "seq").ToString(CultureInfo.InvariantCulture), item, id, WireJson(revision));
    }
}
