using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static string MemoryHash(params JsonNode?[] values) => Digest(WireJson(new JsonArray(values)));
    private static string IntegerText(JsonNode? value) => checked((long)(Num(value) ?? throw new InvalidDataException("Missing numeric review field"))).ToString(CultureInfo.InvariantCulture);

    private static JsonObject RetainDecisions(SqliteCommand cmd, LocalSnapshot snapshot, string stream, JsonObject admission)
    {
        var records = Objects(admission["records"]).ToArray();
        Require(!HasSharing(cmd, snapshot.Repository) || records.Length == 0, "Local retention requires the same sharing audience as native admission");
        string batch = MemoryHash(snapshot.Id, snapshot.Inventory, stream, Copy(admission["generation"]), Copy(admission["attempt"]),
            Copy(admission["status"]), ScanReport.Strings(records.Select(r => Str(r["decision_id"])!)));
        bool created = Execute(cmd, "INSERT INTO assessment_batches VALUES ($p0,$p1,$p2,$p3,$p4,$p5,$p6) ON CONFLICT(id) DO NOTHING",
            batch, snapshot.Id, snapshot.Inventory, stream, IntegerText(admission["generation"]), Str(admission["attempt"]), Str(admission["status"])) > 0;
        if (SchemaVersion(cmd) < 4) InstallMemorySql(cmd, "v4");
        bool dependencies = Execute(cmd, "INSERT INTO dependency_batches VALUES ($p0) ON CONFLICT DO NOTHING", batch) != 0;
        var references = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        InstallMemorySql(cmd, "knowledge");
        int knowledge = 0;
        foreach (var record in records)
        {
            string id = MemoryHash(snapshot.Id, snapshot.Inventory, Copy(record["decision_id"]));
            if (created)
            {
                SaveAssessment(cmd, id, record);
                Execute(cmd, "INSERT INTO batch_assessments VALUES ($p0,$p1)", batch, id);
            }
            if (dependencies) references.Add(id, FileDependencies(cmd, id, record));
            foreach (var artifact in Objects(record["response"]?["investigation"]?["decisive_artifacts"]).Take(4))
                if (RetainCitedSource(cmd, snapshot, record, artifact)) knowledge++;
        }
        if (dependencies)
        {
            foreach (var (symbol, observed) in FindReferences(snapshot, references.Values.SelectMany(names => names)))
                Execute(cmd, "INSERT INTO snapshot_reference_observations VALUES ($p0,$p1,$p2,$p3,$p4) ON CONFLICT DO NOTHING",
                    snapshot.Id, symbol, observed.Membership, observed.Inputs, observed.Count.ToString(CultureInfo.InvariantCulture));
            foreach (var (id, names) in references)
                foreach (string name in names)
                    Execute(cmd, "INSERT INTO assessment_reference_dependencies VALUES ($p0,$p1,$p2) ON CONFLICT DO NOTHING", id, snapshot.Id, name);
        }
        return new() { ["batch"] = batch, ["snapshot"] = snapshot.Id, ["assessments"] = records.Length, ["reused"] = !created, ["new_knowledge_revisions"] = knowledge };
    }

    private static void SaveAssessment(SqliteCommand cmd, string id, JsonObject record)
    {
        var identity = record["identity"]!;
        var response = record["response"]!;
        if (Execute(cmd, "INSERT INTO assessments VALUES ($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8) ON CONFLICT(id) DO NOTHING",
            id, Str(record["decision_id"]), Str(response["review_id"]), Str(identity["subject_key"]), Str(record["basis_fingerprint"]),
            Str(record["response_fingerprint"]), Str(response["decision"]), Str(response["confidence"]), Str(response["summary"])) == 0) return;
        void Questions(string kind, JsonNode? values)
        {
            if (values is not JsonArray questions) return;
            for (int i = 0; i < questions.Count; i++)
                Execute(cmd, "INSERT INTO assessment_questions VALUES ($p0,$p1,$p2,$p3)", id, kind, i.ToString(CultureInfo.InvariantCulture), Str(questions[i]));
        }
        void Evidence(string kind, JsonNode? reference, JsonNode location, string? hash)
        {
            Execute(cmd, "INSERT INTO assessment_evidence VALUES ($p0,$p1,$p2,$p3,$p4,$p5,$p6,$p7,$p8)",
                id, kind, Str(reference), Str(location["path"]), IntegerText(location["start"]?["line"]), IntegerText(location["end"]?["line"]),
                IntegerText(location["start"]?["byte_offset"]), IntegerText(location["end"]?["byte_offset"]), hash);
        }
        Questions("check", response["checks"]);
        if (identity["primary_location_fingerprint"]?["location"] is { } primary)
            Evidence("primary", identity["anchor_id"], primary, null);
        var trace = response["investigation"];
        Questions("blocker", trace?["blockers"]);
        foreach (var artifact in Objects(trace?["decisive_artifacts"]))
            Evidence("retrieved", artifact["artifact_id"], artifact["location"]!, Digest(Str(artifact["excerpt"])!));
    }

    private static HashSet<string> FileDependencies(SqliteCommand cmd, string id, JsonObject record)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        var paths = new HashSet<(string Role, string Path)>();
        void Reference(string? symbol)
        {
            if (symbol == null) return;
            string name = symbol[(symbol.LastIndexOfAny(['.', ':']) + 1)..];
            if (name.Length is > 0 and <= 96 && !char.IsAsciiDigit(name[0]) && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '$')) names.Add(name);
        }
        void File(string role, JsonNode? path)
        {
            if (Str(path) is { } value) paths.Add((role, value));
        }
        var identity = record["identity"]!;
        Reference(Str(identity["occurrence"]?["operation"]?["enclosing_symbol"]));
        Reference(Str(identity["relationship_scope"]?["source"]?["enclosing_symbol"]));
        var primary = identity["primary_location_fingerprint"]?["location"]?["path"];
        File("primary", primary);
        if (Str(primary) is { } path && Path.GetExtension(path).Equals(".razor", StringComparison.OrdinalIgnoreCase)) Reference(Path.GetFileNameWithoutExtension(path));
        foreach (var evidence in Objects(record["native_evidence"]))
        {
            File("native_evidence", evidence["location"]?["path"]);
            foreach (var dependency in Objects(evidence["context"]?["configuration_dependencies"]))
            {
                File("configuration", dependency["declaration"]?["location"]?["path"]);
                File("configured_target", dependency["target_path"]);
            }
        }
        if (record["native_flows"] is JsonArray flows)
            foreach (var flow in flows)
                foreach (var step in Objects(flow)) File(Str(step["kind"]) is "protection" or "ineffective_protection" ? "native_control" : "native_flow", step["location"]?["path"]);
        foreach (var artifact in Objects(record["response"]?["investigation"]?["decisive_artifacts"])) File("decisive_source", artifact["location"]?["path"]);
        foreach (var file in paths)
            Execute(cmd, "INSERT INTO assessment_file_dependencies VALUES ($p0,$p1,$p2) ON CONFLICT DO NOTHING", id, file.Role, file.Path);
        return names;
    }

    private static bool RetainCitedSource(SqliteCommand cmd, LocalSnapshot snapshot, JsonObject record, JsonObject artifact)
    {
        const string author = "mehscan:review";
        var location = artifact["location"]!;
        string path = Str(location["path"])!;
        if (snapshot.Files[path] is not { } source) return false;
        var start = location["start"]!["line"];
        var end = location["end"]!["line"];
        var scope = new JsonObject { ["path"] = path, ["subject_key"] = Copy(record["identity"]!["subject_key"]) };
        string key = MemoryHash(Copy(scope), Copy(source), Copy(start), Copy(end));
        string item = MemoryHash("review-knowledge-item/v1", snapshot.RepositoryId, author, key);
        var revision = new JsonObject { ["item_id"] = item, ["revision_id"] = "", ["parent_revision"] = null, ["key"] = key, ["author"] = author,
            ["origin"] = "source_observation", ["statement"] = $"Deciding source was cited in {path} at lines {start}–{end}.", ["scope"] = scope,
            ["source_sha256"] = new JsonObject { [path] = Copy(source) }, ["evidence"] = ScanReport.Strings(new[] { Str(record["decision_id"])!, Str(artifact["artifact_id"])! }.Distinct().Order(StringComparer.Ordinal)),
            ["observed_at"] = null, ["expires_at"] = null, ["withdrawn"] = false };
        Bind(cmd, "SELECT revision_json FROM review_knowledge WHERE repository_id=$p0 AND item_id=$p1 AND is_head=1", snapshot.RepositoryId, item);
        if (cmd.ExecuteScalar() is string json)
        {
            var head = JsonNode.Parse(json)!.AsObject();
            var prior = revision.DeepClone().AsObject();
            foreach (string field in new[] { "revision_id", "parent_revision", "evidence" }) prior[field] = Copy(head[field]);
            if (JsonNode.DeepEquals(head, prior)) return false;
            revision["parent_revision"] = Copy(head["revision_id"]);
            Execute(cmd, "UPDATE review_knowledge SET is_head=0 WHERE repository_id=$p0 AND item_id=$p1 AND is_head=1", snapshot.RepositoryId, item);
        }
        revision["revision_id"] = MemoryHash("review-knowledge-revision/v1", Copy(revision));
        Execute(cmd, "INSERT INTO review_knowledge VALUES ($p0,$p1,$p2,$p3,1)", snapshot.RepositoryId, item, Str(revision["revision_id"]), WireJson(revision));
        return true;
    }
}
