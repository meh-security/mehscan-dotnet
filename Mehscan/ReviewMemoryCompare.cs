using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed record ReferenceSnapshot(string Membership, string Inputs, int Count);

    private static JsonObject CompareMemory(SqliteCommand cmd, LocalSnapshot snapshot, string stream, string batch, long version)
    {
        Require(version >= 4, "The retained memory store does not contain dependency observations");
        Bind(cmd, """
            SELECT b.snapshot_id,d.batch_id,b.inventory_fingerprint FROM assessment_batches b JOIN snapshots s ON s.id=b.snapshot_id
            LEFT JOIN dependency_batches d ON d.batch_id=b.id WHERE b.id=$p0 AND b.stream=$p1 AND s.repository_id=$p2
            """, batch, stream, snapshot.RepositoryId);
        string baseline, priorInventory;
        using (var row = cmd.ExecuteReader())
        {
            Require(row.Read(), "Retained batch does not match this repository and stream");
            Require(!row.IsDBNull(1), "The retained batch has no captured dependencies");
            baseline = row.GetString(0);
            priorInventory = row.GetString(2);
        }
        var byId = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        var cases = new JsonArray();
        Bind(cmd, """
            SELECT a.id,a.review_id,a.decision_id,d.role,d.path,f.sha256 FROM batch_assessments b JOIN assessments a ON a.id=b.assessment_id
            LEFT JOIN assessment_file_dependencies d ON d.assessment_id=a.id LEFT JOIN snapshot_inputs f ON f.snapshot_id=$p1 AND f.path=d.path
            WHERE b.batch_id=$p0 ORDER BY a.id,d.role,d.path
            """, batch, baseline);
        using (var rows = cmd.ExecuteReader())
            while (rows.Read())
            {
                string id = rows.GetString(0);
                if (!byId.TryGetValue(id, out var entry))
                {
                    byId.Add(id, entry = new() { ["review_id"] = rows.GetString(1), ["decision_id"] = rows.GetString(2), ["files"] = new JsonArray(), ["references"] = new JsonArray() });
                    cases.Add((JsonNode)entry);
                }
                if (rows.IsDBNull(4)) continue;
                string path = rows.GetString(4), role = rows.GetString(3);
                string status = rows.IsDBNull(5) ? "unavailable" : Str(snapshot.Files[path]) is not { } current ? "removed" :
                    current == rows.GetString(5) ? "unchanged" : "modified";
                entry["files"]!.AsArray().Add((JsonNode)new JsonObject { ["path"] = path, ["role"] = role, ["status"] = status });
            }
        Bind(cmd, """
            SELECT e.assessment_id,e.path,e.start_line,e.end_line,e.start_byte,e.end_byte,e.excerpt_sha256
            FROM batch_assessments b JOIN assessment_evidence e ON e.assessment_id=b.assessment_id
            WHERE b.batch_id=$p0 AND e.excerpt_sha256 IS NOT NULL ORDER BY e.assessment_id,e.path,e.start_byte,e.end_byte
            """, batch);
        using (var rows = cmd.ExecuteReader())
            while (rows.Read())
            {
                var entry = byId[rows.GetString(0)];
                string path = rows.GetString(1);
                long start = rows.GetInt64(4), end = rows.GetInt64(5);
                Require(start >= 0 && end >= 0, "Invalid retained evidence offset");
                string status = "unavailable";
                if (snapshot.Captured!.TryGetValue(path, out var bytes) && start <= end && end <= bytes.Length &&
                    (start == bytes.Length || (bytes[(int)start] & 0xc0) != 0x80) && (end == bytes.Length || (bytes[(int)end] & 0xc0) != 0x80))
                {
                    string actual = Convert.ToHexStringLower(SHA256.HashData(bytes.AsSpan((int)start, (int)(end - start))));
                    status = actual == rows.GetString(6) ? "unchanged" : "modified";
                }
                entry["decisive_ranges"] ??= new JsonArray();
                entry["decisive_ranges"]!.AsArray().Add((JsonNode)new JsonObject { ["path"] = path, ["start_line"] = rows.GetInt64(2),
                    ["end_line"] = rows.GetInt64(3), ["status"] = status });
            }

        Bind(cmd, """
            SELECT d.assessment_id,d.symbol,r.membership_sha256,r.inputs_sha256,r.member_count
            FROM batch_assessments b JOIN assessment_reference_dependencies d ON d.assessment_id=b.assessment_id
            JOIN snapshot_reference_observations r ON r.snapshot_id=d.snapshot_id AND r.symbol=d.symbol
            WHERE b.batch_id=$p0 AND d.snapshot_id=$p1 ORDER BY d.assessment_id,d.symbol
            """, batch, baseline);
        var prior = new List<(JsonObject Entry, string Symbol, string Membership, string Inputs, long Count)>();
        using (var rows = cmd.ExecuteReader())
            while (rows.Read()) prior.Add((byId[rows.GetString(0)], rows.GetString(1), rows.GetString(2), rows.GetString(3), rows.GetInt64(4)));
        var currentReferences = baseline == snapshot.Id ? null : FindReferences(snapshot, prior.Select(p => p.Symbol));
        foreach (var item in prior)
        {
            var current = currentReferences?.GetValueOrDefault(item.Symbol);
            string status = current != null && current.Membership != item.Membership ? "membership_changed" :
                current != null && current.Inputs != item.Inputs ? "member_file_changed" : "unchanged";
            Require(item.Count >= 0, "Invalid retained identifier file count");
            item.Entry["references"]!.AsArray().Add((JsonNode)new JsonObject { ["symbol"] = item.Symbol, ["status"] = status,
                ["prior_file_count"] = item.Count, ["current_file_count"] = current?.Count ?? item.Count });
        }
        var components = byId.Values.Where(entry => Objects(entry["files"]).Any(f => Str(f["role"]) == "primary" &&
            string.Equals(Path.GetExtension(Str(f["path"])), ".razor", StringComparison.OrdinalIgnoreCase))).ToArray();
        if (components.Length > 0)
        {
            bool available = false;
            if (version >= 5)
            {
                Bind(cmd, "SELECT 1 FROM razor_render_inventories WHERE snapshot_id=$p0 AND inventory_fingerprint=$p1", baseline, priorInventory);
                available = cmd.ExecuteScalar() != null;
            }
            foreach (var entry in components)
                entry["razor_render_uses"] = new JsonObject { ["scope"] = "sdk_source_render_uses/v1", ["prior_available"] = available, ["current_available"] = false };
        }
        return new() { ["authority"] = "dependency_observations", ["reference_scope"] = "captured_identifier_references/v1",
            ["base_snapshot"] = baseline, ["snapshot"] = snapshot.Id, ["batch"] = batch, ["assessments"] = cases };
    }

    private static Dictionary<string, ReferenceSnapshot> FindReferences(LocalSnapshot snapshot, IEnumerable<string> symbols)
    {
        var paths = symbols.Distinct(StringComparer.Ordinal).ToDictionary(s => s, _ => new List<string>(), StringComparer.Ordinal);
        var result = new Dictionary<string, ReferenceSnapshot>(StringComparer.Ordinal);
        if (paths.Count == 0) return result;
        var lookup = paths.GetAlternateLookup<ReadOnlySpan<char>>();
        foreach (var (file, bytes) in snapshot.Captured!)
        {
            string text = Encoding.UTF8.GetString(bytes);
            int start = 0, offset = 0;
            foreach (var rune in text.EnumerateRunes())
            {
                if (!(Rune.IsLetter(rune) || Rune.IsNumber(rune) || rune.Value is '_' or '$'))
                {
                    Add(offset);
                    start = offset + rune.Utf16SequenceLength;
                }
                offset += rune.Utf16SequenceLength;
            }
            Add(offset);
            void Add(int end)
            {
                if (start < end && lookup.TryGetValue(text.AsSpan(start, end - start), out var hits) && (hits.Count == 0 || hits[^1] != file)) hits.Add(file);
            }
        }
        foreach (var (symbol, files) in paths)
        {
            var members = new JsonArray();
            foreach (string file in files) members.Add((JsonNode)new JsonArray((JsonNode)file, Copy(snapshot.Files[file])));
            result.Add(symbol, new(Digest(WireJson(new JsonArray((JsonNode)"identifier-membership/v1", ScanReport.Strings(files)))),
                Digest(WireJson(new JsonArray((JsonNode)"identifier-member-inputs/v1", members))), files.Count));
        }
        return result;
    }
}
