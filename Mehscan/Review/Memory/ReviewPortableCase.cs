using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private const int MaxCaseBytes = 64 * 1024 * 1024;
    private const string PortableCaseTable = "review_portable_cases";

    internal static JsonObject PortableCase(string command, string projectRun, string? file)
    {
        var project = ProjectReceipt.Resolve(projectRun);
        Require(Str(project["memory"]?["reason"]) != "temporary_mode", "Portable cases require persistent review memory");
        string root = BoundRoot(Str(project["source_root"])!);
        var cache = BoundProjectInventory(root, Str(project["inventory"])!, out string fingerprint);
        Require(Str(project["inventory_fingerprint"]) == fingerprint, "Portable case inventory differs from its project receipt");
        var snapshot = CaptureSources(root, cache, fingerprint);
        string stream = Str(project["stream"])!, journal = Str(project["state_store"])!;
        string? store = Str(project["memory_store"]), deployment = Str(project["deployment"]);
        bool restore = command == "memory-case-restore", export = command == "memory-case-export";
        if (file != null)
        {
            file = Path.GetFullPath(file);
            ProjectReceipt.Outside(root, file);
        }
        JsonObject? archive = restore ? ReadCaseFile(file!, snapshot, stream, deployment) : null;

        using var guard = LockKnowledgeStore(root, snapshot.Repository, ref store);
        CheckStore(root, store!);
        try
        {
            using var db = !restore && !File.Exists(store) ? null : new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = store, Pooling = false, ForeignKeys = true, Mode = restore ? SqliteOpenMode.ReadWriteCreate : SqliteOpenMode.ReadOnly
            }.ToString());
            db?.Open();
            using var tx = db?.BeginTransaction(deferred: !restore);
            using var cmd = db?.CreateCommand();
            if (cmd != null) cmd.Transaction = tx;
            var sharing = cmd == null ? null : SharingBinding(cmd, snapshot.Repository);
            var saved = cmd == null ? null : ReadCaseHistory(cmd, snapshot.RepositoryId, stream, deployment);
            if (restore)
            {
                Require(JsonNode.DeepEquals(archive!["sharing"], sharing), "Portable case belongs to a different sharing audience");
                string id = Str(archive["archive_id"])!;
                if (saved != null)
                {
                    Require(Str(saved["archive_id"]) == id, "A different case is already restored for this project and deployment");
                    return CaseReceipt(id, archive, snapshot, true);
                }
                foreach (var table in CaseTables)
                {
                    if (!HasMemoryTable(cmd!, table.Table)) continue;
                    Bind(cmd!, $"SELECT 1 FROM {table.Table} WHERE repository_id=$p0 LIMIT 1", snapshot.RepositoryId);
                    Require(cmd!.ExecuteScalar() == null, "Case restore requires empty review records for the destination repository");
                }
                Require(!File.Exists(Path.Combine(journal, "transactions.jsonl")), "Case restore requires a destination without a native review journal");
                ValidateCaseRecords(root, snapshot, archive["records"]!.AsObject(), archive["review_history"]!);
                if (archive["source_inputs"] is JsonObject sourceInputs && Str(archive["source"]?["fingerprint"]) == snapshot.Source)
                    PrepareCaseQuestions(root, cache, fingerprint, sourceInputs);
                InstallSchema(cmd!);
                RestoreCaseRecords(cmd!, snapshot.RepositoryId, archive["records"]!.AsObject());
                InstallMemorySql(cmd!, "portable");
                var history = Pick(archive, "archive_id", "source", "review_history", "source_inputs");
                Execute(cmd!, "INSERT INTO review_portable_cases VALUES ($p0,$p1,$p2,$p3,$p4)", snapshot.RepositoryId, stream, deployment ?? "", id, WireJson(history));
                tx!.Commit();
                return CaseReceipt(id, archive, snapshot, false);
            }

            if (command == "memory-case-open")
            {
                Require(saved != null && Str(saved["source"]?["fingerprint"]) == snapshot.Source, "Opening archived source questions requires the matching source snapshot");
                var archivedInputs = saved!["source_inputs"] as JsonObject ?? throw new InvalidDataException("The restored case has no source review inputs");
                var (inspected, proposals, evidence) = PrepareCaseQuestions(root, cache, fingerprint, archivedInputs);
                var result = AdmitSourceQuestions(root, file!, cache, fingerprint, inspected, proposals, evidence, replayOutput: true);
                result["project_run"] = BindLeadProject(root, file!, Str(result["input_fingerprint"])!, stream, journal, store!, deployment);
                return result;
            }

            var historyRows = (saved?["review_history"]?.DeepClone() as JsonArray) ?? new JsonArray();
            if (File.Exists(Path.Combine(journal, "transactions.jsonl")))
            {
                string key = StateStreamKey(Str(snapshot.Repository["repository_key"])!, stream);
                var native = Journal(journal, key, false, project: state => state.PortableHistory(key));
                if (native.Count > 0)
                {
                    var decisions = native["decisions"]!;
                    native["file_dependencies"] = MapObjects(Objects(CaseFileDependencies(cmd, snapshot.RepositoryId, stream))
                        .Where(d => decisions[Str(d["decision_id"])!] != null).Select(d => d.DeepClone().AsObject()));
                    historyRows.Add((JsonNode)native);
                }
            }
            if (!export) return new() { ["source"] = Copy(saved?["source"]), ["review_history"] = historyRows };

            var source = new JsonObject { ["fingerprint"] = snapshot.Source, ["files"] = Copy(snapshot.Files) };
            var inputs = cache["source_inputs"] ?? (Str(saved?["source"]?["fingerprint"]) == snapshot.Source ? saved?["source_inputs"] : null);
            var records = cmd == null ? new JsonObject(CaseTables.Select(t => KeyValuePair.Create(t.Section, (JsonNode?)new JsonArray()))) : ReadCaseRecords(cmd, snapshot.RepositoryId);
            var data = new JsonObject
            {
                ["schema_version"] = 1, ["repository"] = Copy(snapshot.Repository), ["stream"] = stream, ["deployment"] = deployment,
                ["source"] = source, ["sharing"] = Copy(sharing), ["records"] = records, ["review_history"] = historyRows, ["source_inputs"] = Copy(inputs)
            };
            string manifest = CaseArchiveId(data);
            data["archive_id"] = manifest;
            WriteCaseFile(file!, data);
            return CaseReceipt(manifest, data, snapshot, false);
        }
        catch (SqliteException e) { throw new InvalidDataException($"Local portable case database: {e.Message}", e); }
    }

    private static (JsonObject[] Inspected, JsonObject[] Proposals, List<JsonObject> Evidence) PrepareCaseQuestions(string root,
        JsonObject cache, string fingerprint, JsonObject inputs)
    {
        Require(inputs["questions"] is JsonArray && (inputs["additional_sources"] == null || inputs["additional_sources"] is JsonArray), "Invalid archived source questions");
        var plan = BuildSourcePlan(root, cache, fingerprint, [], false);
        var proposals = new JsonArray();
        foreach (var proposal in Objects(inputs["questions"]))
        {
            var draft = proposal.DeepClone().AsObject();
            var anchor = draft["anchor"] ?? throw new InvalidDataException("Archived source question is missing its anchor");
            ulong first = Num(anchor["start_line"]) ?? throw new InvalidDataException("Archived source question is missing a starting line");
            ulong last = Num(anchor["end_line"]) ?? throw new InvalidDataException("Archived source question is missing an ending line");
            var candidates = Objects(plan["assignments"]).Where(a => Objects(a["windows"]).Any(w =>
                Str(w["path"]) == Str(anchor["path"]) && (ulong)(int)w["start_line"]! <= first && (ulong)(int)w["end_line"]! >= last)).ToArray();
            var assignment = candidates.FirstOrDefault(a => Str(a["id"]) == Str(draft["assignment_id"])) ?? candidates.FirstOrDefault();
            Require(assignment != null, "Archived source question is outside the current source plan");
            draft["assignment_id"] = Copy(assignment!["id"]);
            proposals.Add((JsonNode)draft);
        }
        var input = new JsonObject { ["plan"] = plan, ["proposals"] = proposals, ["inspected"] = Copy(inputs["additional_sources"]) ?? new JsonArray() };
        return ValidateSourceAdmission(root, cache, fingerprint, input);
    }

    private static JsonObject? ReadCaseHistory(SqliteCommand cmd, string repository, string stream, string? deployment)
    {
        if (!HasMemoryTable(cmd, PortableCaseTable)) return null;
        Bind(cmd, "SELECT history_json FROM review_portable_cases WHERE repository_id=$p0 AND stream=$p1 AND deployment=$p2", repository, stream, deployment ?? "");
        return cmd.ExecuteScalar() is string json ? JsonNode.Parse(json)!.AsObject() : null;
    }

    private static string CaseArchiveId(JsonObject content) => MemoryHash("review-portable-case/v1", Copy(content));

    private static JsonObject ReadCaseFile(string file, LocalSnapshot snapshot, string stream, string? deployment)
    {
        var bytes = ReadIntakeBytes(file, "Portable case", MaxCaseBytes);
        using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 128 });
        var root = json.RootElement;
        ContractFields(root, "schema_version", "repository", "stream", "deployment", "source", "sharing", "records", "review_history", "source_inputs", "archive_id");
        Require(Number(root, "schema_version") == 1 && Text(root, "stream") == stream && ModelNullableText(root, "deployment") == deployment,
            "Portable case belongs to a different stream or deployment");
        var data = JsonObject.Create(root.Clone())!;
        Require(JsonNode.DeepEquals(data["repository"], snapshot.Repository), "Portable case belongs to a different repository");
        string id = Text(root, "archive_id");
        data.Remove("archive_id");
        Require(id == CaseArchiveId(data), "Portable case does not match its manifest digest");
        data["archive_id"] = id;
        var source = Typed(root, "source", JsonValueKind.Object);
        ContractFields(source, "fingerprint", "files");
        const string sourcePrefix = "review-sources-v1-";
        string sourceFingerprint = Text(source, "fingerprint");
        var paths = Typed(source, "files", JsonValueKind.Object).EnumerateObject();
        Require(sourceFingerprint.StartsWith(sourcePrefix, StringComparison.Ordinal) && ValidPublishedHash(sourceFingerprint[sourcePrefix.Length..]) &&
            paths.All(p => RelativeArtifactPath(p.Name) && p.Value.ValueKind == JsonValueKind.String && ValidPublishedHash(p.Value.GetString())), "Invalid portable source manifest");
        if (sourceFingerprint == snapshot.Source)
            Require(JsonNode.DeepEquals(snapshot.Files, data["source"]!["files"]), "Portable source manifest differs from the matching checkout");
        Typed(root, "records", JsonValueKind.Object);
        ValidatePortableHistory(Array(root, "review_history"), snapshot.Repository);
        if (Field(root, "source_inputs") is { ValueKind: not JsonValueKind.Null } inputs)
        {
            ContractFields(inputs, "prepared_inventory", "source_fingerprint", "questions", "additional_sources");
            foreach (var proposal in Array(inputs, "questions")) FindingContract.ReadInventory(proposal, "Proposal");
            if (inputs.TryGetProperty("additional_sources", out _))
                foreach (var window in Array(inputs, "additional_sources")) FindingContract.ReadInventory(window, "SourceWindow");
        }
        return data;
    }

    private static void WriteCaseFile(string output, JsonObject data)
    {
        string json = WireJson(data);
        Require(Encoding.UTF8.GetByteCount(json) <= MaxCaseBytes, "Portable case exceeds 64 MiB");
        string directory = Path.GetDirectoryName(output)!;
        Require(ChangedPaths.Kind(output) == PathKind.Missing && Directory.Exists(directory), "Portable export requires a new file in an existing directory");
        string staged = Path.Combine(directory, ".mehscan-case-" + Guid.NewGuid().ToString("N"));
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var file = new FileStream(staged, options))
            {
                file.Write(Encoding.UTF8.GetBytes(json));
                file.Flush(flushToDisk: true);
            }
            File.Move(staged, output);
        }
        finally { File.Delete(staged); }
    }

    private static JsonObject CaseReceipt(string id, JsonObject archive, LocalSnapshot snapshot, bool replayed) => new()
    {
        ["archive_id"] = id, ["source_fingerprint"] = Copy(archive["source"]!["fingerprint"]),
        ["source_matches_current_inventory"] = Str(archive["source"]!["fingerprint"]) == snapshot.Source,
        ["review_history_segments"] = archive["review_history"]!.AsArray().Count, ["replayed"] = replayed
    };
}
