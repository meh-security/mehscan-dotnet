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
        if (repository != null) ValidateSharing(repository, binding);
        return binding;
    }

    private static void ValidateSharing(JsonNode repository, JsonObject binding)
    {
        string enrollment = Str(binding["enrollment"])!, db = Str(binding["database_id"])!;
        string repo = Str(repository["repository_key"])!;
        const string prefix = "github.com/repositories/";
        string id = repo.StartsWith(prefix, StringComparison.Ordinal) ? repo[prefix.Length..] : "";
        string audience = enrollment.StartsWith(repo + "/", StringComparison.Ordinal) ? enrollment[(repo.Length + 1)..] : "";
        Require(id.Length is > 0 and <= 20 && id[0] != '0' && id.All(char.IsAsciiDigit) &&
            (repository["source_repository_key"] == null || Str(repository["source_repository_key"]) == repo) &&
            audience.Length is > 0 and <= 63 && audience[0] != '-' && audience.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-') &&
            db.Length > 0 && System.Text.Encoding.UTF8.GetByteCount(db) <= 128 && !db.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)), "Invalid sharing enrollment");
    }

    private static JsonObject? LocalizeKnowledge(JsonObject item, string? prefix)
    {
        prefix = prefix?.TrimEnd('/');
        if (string.IsNullOrEmpty(prefix)) return item;
        var local = item.DeepClone().AsObject();
        var scope = local["scope"]!.AsObject();
        if (Str(scope["path"]) is { } path)
        {
            if (path == prefix || prefix.StartsWith(path + "/", StringComparison.Ordinal)) scope.Remove("path");
            else if (path.StartsWith(prefix + "/", StringComparison.Ordinal)) scope["path"] = path[(prefix.Length + 1)..];
            else return null;
        }
        var sources = local["source_sha256"]!.AsObject();
        if (!sources.All(p => p.Key.StartsWith(prefix + "/", StringComparison.Ordinal))) return null;
        local["source_sha256"] = new JsonObject(sources.Select(p => KeyValuePair.Create(p.Key[(prefix.Length + 1)..], Copy(p.Value))));
        return local;
    }

    private sealed record WorkKnowledge(JsonObject[] Items, JsonObject? Sharing, JsonObject[] LeadMatches, JsonObject[] ModelChecks, JsonObject? Restored)
    {
        internal static readonly WorkKnowledge Empty = new([], null, [], [], null);

        internal WorkKnowledge WithoutModel(string model) => new(Items.Where(i => Str(i["model_id"]) != model).ToArray(), Sharing, LeadMatches,
            ModelChecks.Where(c => Str(c["model_id"]) != model).ToArray(), Restored);

        internal static WorkKnowledge Load(string root, string? store, JsonObject cache, string input, string stream, string? deployment)
        {
            if (store == null || !File.Exists(store)) return Empty;
            CheckStore(root, store);
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = store, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            db.Open();
            using var tx = db.BeginTransaction(deferred: true);
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            if (!HasMemoryTable(cmd, "review_knowledge") && !HasMemoryTable(cmd, "review_sharing") && !HasMemoryTable(cmd, LeadMatchTable) && !HasMemoryTable(cmd, ModelTable) && !HasMemoryTable(cmd, PortableCaseTable)) return Empty;
            return Select(cmd, root, CaptureSources(root, cache, input), stream, deployment, cache["identity_catalog"]!["subjects"]!);
        }

        internal static WorkKnowledge Select(SqliteCommand cmd, string root, LocalSnapshot snapshot, string stream, string? deployment, JsonNode subjects)
        {
            var sharing = SharingBinding(cmd, snapshot.Repository);
            var listed = ListKnowledge(cmd, snapshot, null, false, sharing);
            var leads = ReadLeadReceipts(cmd, snapshot, stream, deployment).SelectMany(r => Objects(r["matches"])).ToArray();
            var facts = Objects(listed["items"]).Where(i => Flag(i["applicable_to_current_source"])).Select(i => i["sharing"] == null ?
                i["revision"]!.AsObject() : LocalizeKnowledge(i["revision"]!.AsObject(), Str(snapshot.Repository["path_prefix"]))!)
                .Where(i => Str(i["scope"]?["environment"]) is not { } environment || environment == deployment);
            var checks = ReadModelWork(cmd, root, snapshot, deployment);
            var premises = checks.SelectMany(row => Words(row, "review_ids").Select(id => Str(subjects[id]?["subject_key"]))
                .OfType<string>().Distinct(StringComparer.Ordinal).Select(subject => ModelPremise(row, subject)));
            return new([.. facts, .. leads.Where(row => Str(row["disposition"]) == "reassess").Select(ReassessmentPremise), .. premises], sharing, leads, checks,
                RestoredReviewContext(cmd, snapshot, stream, deployment));
        }

        private static JsonObject ModelPremise(JsonObject row, string subject)
        {
            string item = MemoryHash("model-review-premise/v1", Copy(row["model_id"]), Copy(row["check_id"]), subject);
            string version = MemoryHash(item, Copy(row["basis_id"]), Copy(row["status"]), Copy(row["last_decision_id"]),
                MapObjects(Objects(row["evidence"]).Select(e => Pick(e, "id", "sha256", "availability", "current_sha256"))));
            var proof = Objects(row["evidence"]).ToArray();
            var source = new JsonObject(proof.Where(e => Str(e["artifact"]) == "source" && Str(e["availability"]) == "current")
                .GroupBy(e => Str(e["path"])!, StringComparer.Ordinal).Select(g => KeyValuePair.Create(g.Key, Copy(g.First()["sha256"]))));
            return new()
            {
                ["item_id"] = item, ["revision_id"] = version, ["key"] = Copy(row["check_id"]), ["parent_revision"] = null, ["model_id"] = Copy(row["model_id"]),
                ["author"] = "mehscan:threat-model", ["origin"] = "inference", ["scope"] = new JsonObject { ["subject_key"] = subject },
                ["statement"] = Str(row["question"]) + " " + (Str(row["answer"]) ?? Str(row["reason"])), ["source_sha256"] = source,
                ["evidence"] = JsonStrings(proof.Select(e => Str(e["path"]) + "#" + Str(e["sha256"]))),
                ["expires_at"] = null, ["withdrawn"] = false
            };
        }

        internal IEnumerable<string> Premises(JsonNode identity) => Items.Where(i => Str(i["author"]) != "mehscan:review" && KnowledgeApplies(i["scope"]!.AsObject(), identity))
            .Select(i => Str(i["revision_id"])!);

        internal JsonObject? Context(JsonNode payload, JsonObject binding)
        {
            var ids = Words(payload, "review_ids").ToArray();
            bool full = ids.Length == 0 || ids.SequenceEqual(Words(payload, "planned_review_ids"));
            var items = new JsonArray();
            var links = new SortedDictionary<string, JsonArray>(ChangedSnapshot.PathOrder);
            int auto = 0, omitted = 0;
            foreach (var item in Items)
            {
                var scope = item["scope"]!.AsObject();
                var matches = ids.Where(id => binding["subjects"]![id] is {} subject && KnowledgeApplies(scope, subject)).ToArray();
                if (matches.Length == 0 && !(full && scope["subject_key"] == null)) continue;
                if (Str(item["author"]) == "mehscan:review" && ++auto > 32) { omitted++; continue; }
                items.Add(Copy(item));
                foreach (string id in matches)
                {
                    if (!links.TryGetValue(id, out var list)) links[id] = list = [];
                    list.Add(Copy(item["revision_id"]));
                }
            }
            var matched = LeadMatches.Where(row => Str(row["review_id"]) is { } review
                ? ids.Contains(review, StringComparer.Ordinal) && Str(binding["subjects"]?[review]?["subject_key"]) == Str(row["subject_key"])
                : full).ToArray();
            var checks = ModelChecks.Where(row => full || Words(row, "review_ids").Intersect(ids, StringComparer.Ordinal).Any()).ToArray();
            if (items.Count == 0 && Sharing == null && matched.Length == 0 && checks.Length == 0 && Restored == null) return null;
            var context = new JsonObject { ["items"] = items, ["by_review"] = new JsonObject(links.Select(p => KeyValuePair.Create(p.Key, (JsonNode?)p.Value))) };
            if (matched.Length > 0) context["lead_matches"] = MapObjects(matched.Select(row => (JsonObject)row.DeepClone()));
            if (omitted > 0) context["omitted_source_links"] = omitted;
            if (Sharing != null) context["sharing"] = Copy(Sharing);
            const int limit = 256 * 1024;
            if (Restored != null)
            {
                var supplemental = Pick(Restored, "archive_id", "open_review_ids", "pending_questions");
                supplemental["decisions"] = MapObjects(Objects(Restored["decisions"]).Where(row => full || ids.Contains(Str(row["review_id"]), StringComparer.Ordinal))
                    .Take(32).Select(row => row.DeepClone().AsObject()));
                int budget = Math.Min(64 * 1024, limit - System.Text.Encoding.UTF8.GetByteCount(WireJson(context)) - 128);
                context["restored_review_history"] = System.Text.Encoding.UTF8.GetByteCount(WireJson(supplemental)) <= budget
                    ? supplemental : Pick(Restored, "archive_id");
            }
            if (checks.Length > 0)
            {
                var projected = new JsonArray();
                int remaining = limit - System.Text.Encoding.UTF8.GetByteCount(WireJson(context)) - 128;
                foreach (var check in checks.OrderBy(row => SettledModelStatus(Str(row["status"])!)))
                {
                    int bytes = System.Text.Encoding.UTF8.GetByteCount(WireJson(check)) + 1;
                    if (bytes > remaining) continue;
                    projected.Add(Copy(check));
                    remaining -= bytes;
                }
                if (projected.Count > 0) context["threat_model_checks"] = projected;
                if (projected.Count < checks.Length) context["omitted_model_checks"] = checks.Length - projected.Count;
            }
            Require(System.Text.Encoding.UTF8.GetByteCount(WireJson(context)) <= limit, "Applicable knowledge exceeds 256 KiB");
            return context;
        }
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
