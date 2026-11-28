using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static readonly string[] PublicationTables = ["upstream_repository", "assessment_batches", "assessments", "batch_assessments",
        "assessment_evidence", "assessment_questions", "published_file_dependencies", "published_inputs"];

    private static HashSet<string> PublicationSchema(SqliteCommand cmd, string key)
    {
        Bind(cmd, "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' AND name NOT GLOB 'turso_*' AND name NOT GLOB '__turso_internal_*'");
        var tables = new HashSet<string>(StringComparer.Ordinal);
        using (var rows = cmd.ExecuteReader()) while (rows.Read()) tables.Add(rows.GetString(0));
        if (tables.Count == 0) return tables;
        Require(tables.Contains("upstream_repository"), "upstream is not a dedicated Mehscan publication database");
        Bind(cmd, "SELECT repository_key,version FROM upstream_repository WHERE singleton=1");
        using (var rows = cmd.ExecuteReader())
        {
            Require(rows.Read(), "upstream repository metadata is missing");
            Require(rows.GetString(0) == key && rows.GetInt64(1) == 1, "upstream belongs to another repository or uses an unsupported schema");
        }
        Require(PublicationTables.All(tables.Contains), "upstream publication schema is incomplete");
        return tables;
    }

    private static JsonObject PublicationContext(SqliteCommand cmd, HashSet<string> schema, string key, string repository, string snapshot, string inventory, string stream, CancellationToken cancellation)
    {
        var history = new JsonArray();
        bool resolutions = schema.Contains("review_resolutions");
        var publications = schema.Count == 0 ? new JsonArray() : Publications(inventory);
        if (schema.Contains("publication_lineage"))
        {
            Bind(cmd, """
                SELECT DISTINCT b.inventory_fingerprint FROM assessment_batches b JOIN publication_lineage l ON l.publication_id=b.id
                WHERE b.repository_key=$p0 AND b.repository_id=$p1 AND b.snapshot_id=$p2 AND b.stream=$p3
                AND l.prepared_inventory=$p4 AND b.inventory_fingerprint!=$p4 ORDER BY b.inventory_fingerprint
                """, key, repository, snapshot, stream, inventory);
            var effective = new List<string>();
            using (var rows = cmd.ExecuteReader()) while (rows.Read()) effective.Add(rows.GetString(0));
            foreach (string fingerprint in effective)
                history.Add((JsonNode)new JsonObject { ["effective_inventory"] = fingerprint, ["publications"] = Publications(fingerprint) });
        }
        var conflicting = new JsonObject();
        foreach (var group in Objects(publications).SelectMany(p => Objects(p["assessments"])).GroupBy(a => Str(a["subject_key"])!, StringComparer.Ordinal).OrderBy(g => g.Key, ChangedSnapshot.PathOrder))
        {
            string[] verdicts = group.Select(a => Str(a["verdict"])!).Distinct().Order(StringComparer.Ordinal).ToArray();
            if (verdicts.Length > 1) conflicting[group.Key] = JsonStrings(verdicts);
        }
        return new() { ["authority"] = "upstream_context", ["source_review_history"] = history, ["publications"] = publications,
            ["conflicting_verdicts"] = conflicting, ["resolution_enabled"] = resolutions, ["review_state"] = ProjectPublishedHeads(publications, cancellation) };

        JsonArray Publications(string effective)
        {
            Bind(cmd, """
                SELECT id,publisher_label,attempt_status FROM assessment_batches WHERE repository_key=$p0 AND repository_id=$p1 AND snapshot_id=$p2
                AND inventory_fingerprint=$p3 AND stream=$p4 ORDER BY id
                """, key, repository, snapshot, effective, stream);
            var items = new JsonArray();
            using (var rows = cmd.ExecuteReader())
                while (rows.Read()) items.Add((JsonNode)new JsonObject { ["id"] = rows.GetString(0), ["publisher_label"] = rows.GetString(1), ["attempt_status"] = rows.GetString(2) });
            foreach (var p in Objects(items))
            {
                cancellation.ThrowIfCancellationRequested();
                string id = Str(p["id"])!;
                p["assessments"] = BatchAssessments(cmd, id);
                Bind(cmd, """
                    SELECT a.decision_id,d.role,d.path,f.sha256 FROM batch_assessments b JOIN assessments a ON a.id=b.assessment_id
                    JOIN published_file_dependencies d ON d.publication_id=b.batch_id AND d.assessment_id=a.id
                    JOIN published_inputs f ON f.snapshot_id=d.snapshot_id AND f.path=d.path
                    WHERE b.batch_id=$p0 ORDER BY a.id,d.role,d.path
                    """, id);
                var dependencies = new JsonArray();
                using (var rows = cmd.ExecuteReader())
                    while (rows.Read()) dependencies.Add((JsonNode)new JsonObject { ["decision_id"] = rows.GetString(0), ["role"] = rows.GetString(1),
                        ["path"] = rows.GetString(2), ["sha256"] = rows.IsDBNull(3) ? null : rows.GetString(3) });
                p["file_dependencies"] = dependencies;
                if (!resolutions || !id.StartsWith("resolution:", StringComparison.Ordinal)) continue;
                Bind(cmd, "SELECT body FROM review_resolutions WHERE publication_id=$p0", id);
                if (cmd.ExecuteScalar() is string json)
                {
                    try { p["resolution"] = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { MaxDepth = 128, AllowDuplicateProperties = false }); }
                    catch (JsonException) { p["resolution"] = null; }
                }
            }
            return items;
        }
    }

    private sealed record PublishedHead(string Id, string Publication, JsonObject Assessment);

    private static bool ValidPublishedHash(string? value) => value is { Length: 64 } && !value.AsSpan().ContainsAnyExcept("0123456789abcdefABCDEF");
    private static bool HasHashPrefix(string? value, string prefix) => value != null && value.StartsWith(prefix, StringComparison.Ordinal) && ValidPublishedHash(value[prefix.Length..]);
    private static string? ResolutionText(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static string[]? ResolutionParents(JsonObject publication, JsonObject a)
    {
        if (publication["resolution"] is not JsonObject r || r.Any(p => p.Key is not ("decision_id" or "parents" or "reviewer_kind" or "reviewer_contract" or "rationale"))) return null;
        string? decision = ResolutionText(r["decision_id"]), reviewer = ResolutionText(r["reviewer_kind"]), rationale = ResolutionText(r["rationale"]);
        string? contract = ResolutionText(r["reviewer_contract"]);
        if (!HasHashPrefix(decision, "mehscanDecision/v1:") || decision != Str(a["decision_id"]) || reviewer is not ("ai" or "engineer") ||
            string.IsNullOrWhiteSpace(rationale) || Encoding.UTF8.GetByteCount(rationale) > 8192 || (r["reviewer_contract"] != null || reviewer == "ai") &&
            (string.IsNullOrWhiteSpace(contract) || Encoding.UTF8.GetByteCount(contract) > 256 || contract.Any(char.IsControl)) || r["parents"] is not JsonArray parents) return null;
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var node in parents)
        {
            string? id = ResolutionText(node);
            if (!HasHashPrefix(id, "mehscanDecision/v1:") && !HasHashPrefix(id, "resolution:")) return null;
            ids.Add(id!);
        }
        if (ids.Count is < 1 or > 2048) return null;
        var inputs = Objects(publication["file_dependencies"]).Where(d => Str(d["decision_id"]) == decision && ValidPublishedHash(Str(d["sha256"])))
            .Select(d => Str(d["path"])).ToHashSet(StringComparer.Ordinal);
        return Objects(a["evidence"]).Any(e => inputs.Contains(Str(e["path"])) && (Str(e["kind"]) == "primary" || ValidPublishedHash(Str(e["excerpt_sha256"])))) ? ids.ToArray() : null;
    }

    private static JsonObject ProjectPublishedHeads(JsonArray publications, CancellationToken cancellation)
    {
        var known = new SortedDictionary<string, PublishedHead>(ChangedSnapshot.PathOrder);
        var unapplied = new SortedSet<string>(ChangedSnapshot.PathOrder);
        var candidates = new Dictionary<string,(PublishedHead Head, string[] Parents)>();
        foreach (var p in Objects(publications))
        {
            string id = Str(p["id"])!;
            if (id.StartsWith("resolution:", StringComparison.Ordinal))
            {
                unapplied.Add(id);
                if (p["assessments"] is JsonArray { Count: 1 } rows && rows[0] is JsonObject a && ResolutionParents(p, a) is {} parents)
                    candidates[id] = (new(id, id, a), parents);
            }
            else foreach (var a in Objects(p["assessments"]))
            {
                string decision = Str(a["decision_id"])!;
                known.TryAdd(decision, new(decision, id, a));
            }
        }

        var superseded = new HashSet<string>(StringComparer.Ordinal);
        var ready = new Queue<string>();
        var missing = new Dictionary<string,int>();
        var waiting = candidates.SelectMany(c => c.Value.Parents.Where(p => !known.ContainsKey(p)).Select(p => (Parent: p, Child: c.Key))).ToLookup(e => e.Parent, e => e.Child);
        foreach (var (id, candidate) in candidates)
        {
            missing[id] = candidate.Parents.Count(p => !known.ContainsKey(p));
            if (missing[id] == 0) ready.Enqueue(id);
        }
        while (ready.TryDequeue(out var id))
        {
            cancellation.ThrowIfCancellationRequested();
            var (head, parents) = candidates[id];
            if (known.ContainsKey(id) || parents.Any(p => Str(known[p].Assessment["subject_key"]) != Str(head.Assessment["subject_key"]) ||
                Str(known[p].Assessment["review_id"]) != Str(head.Assessment["review_id"]))) continue;
            known.Add(id, head);
            superseded.UnionWith(parents);
            superseded.Add(Str(head.Assessment["decision_id"])!);
            unapplied.Remove(id);
            foreach (string child in waiting[id]) if (--missing[child] == 0) ready.Enqueue(child);
        }

        var findings = new JsonObject();
        foreach (var group in known.Values.Where(h => !superseded.Contains(h.Id)).GroupBy(h => Str(h.Assessment["subject_key"])!).OrderBy(g => g.Key, ChangedSnapshot.PathOrder))
        {
            bool Open(PublishedHead head) => Str(head.Assessment["verdict"]) == "needs_review" || head.Assessment["questions"] is JsonArray { Count: > 0 };
            var verdicts = group.Where(h => !Open(h)).Select(h => Str(h.Assessment["verdict"])!).ToHashSet(StringComparer.Ordinal);
            string status = verdicts.Contains("issue") && verdicts.Contains("not_issue") ? "disputed" : group.Any(Open) ? "needs_review" : "settled";
            findings[group.Key] = new JsonObject { ["status"] = status, ["verdict"] = status == "settled" ? verdicts.Order(ChangedSnapshot.PathOrder).FirstOrDefault() : null,
                ["current"] = MapObjects(group.Select(h => new JsonObject { ["id"] = h.Id, ["publication"] = h.Publication, ["assessment"] = Copy(h.Assessment) })) };
        }
        return new() { ["findings"] = findings, ["unapplied_resolutions"] = JsonStrings(unapplied) };
    }
}
