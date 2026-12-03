using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static JsonObject ExportClosedMemory(string path, string? sourceRoot = null) => ClosedPublication(path, false, sourceRoot).Content;

    private sealed record PublicationInput(string Root, LocalSnapshot Snapshot, string Stream, string Batch, string? PreparedInventory, JsonObject Content);
    private sealed record ClosedMemoryBinding(string Root, LocalSnapshot Snapshot, string Stream, string Store, string Batch,
        JsonObject Inventory, JsonObject Admission);

    private static PublicationInput ClosedPublication(string path, bool withIds, string? sourceRoot = null)
    {
        var (root, snapshot, stream, store, batch, cache, _) = ReadClosedMemory(path, sourceRoot);
        return new(root, snapshot, stream, batch, Str(cache["source_inputs"]?["prepared_inventory"]),
            ReadMemoryContext(root, store, snapshot, stream, batch, true, cache["scan"]?["impact_scope"]?["comparison"], withIds));
    }

    private static ClosedMemoryBinding ReadClosedMemory(string path, string? sourceRoot = null, bool includeReviewDependencies = false)
    {
        using var file = File.OpenRead(path);
        using var parsed = JsonDocument.Parse(file, new JsonDocumentOptions { AllowDuplicateProperties = false });
        var receipt = parsed.RootElement;
        var binding = ClosedReport.ReadCloseBinding(receipt);
        var (projectPath, digest, generation) = binding;
        var descriptor = ProjectReceipt.Resolve(projectPath);
        var project = ProjectReceipt.Open(projectPath, descriptor);
        string root = project.SourceRoot, stream = Str(descriptor["stream"])!, store = Str(descriptor["memory_store"])!;
        if (sourceRoot != null)
            Require(Path.GetRelativePath(BoundRoot(root), BoundRoot(sourceRoot)) == ".", "Publication checkout differs from the closed project");
        ProjectReceipt.Outside(root, Path.GetFullPath(path));
        string findings = ClosedReport.CheckAdmittedProject(project, binding, "Close receipt differs from the admitted project");
        byte[] bytes = ClosedReport.ReadVerifiedFindings(findings, digest);
        using (var report = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 128 })) FindingContract.Read(report.RootElement, true);
        var memory = Typed(receipt, "memory", JsonValueKind.Object);
        Require(Text(memory, "status") == "retained" && Str(descriptor["memory"]?["reason"]) != "temporary_mode", "Export requires a retained close receipt");
        var cache = BoundProjectInventory(root, project.Inventory, out var fingerprint);
        var snapshot = CaptureSources(root, cache, fingerprint);
        string key = StateStreamKey(Str(snapshot.Repository["repository_key"])!, stream);
        ulong sequence = Number(receipt, "sequence");
        var admission = Journal(Str(descriptor["state_store"])!, key, false,
            project: state => state.Admission(key, generation, snapshot, includeReviewDependencies), through: sequence);
        string batch = RetainedBatchId(snapshot, stream, admission);
        var terminal = Typed(receipt, "result", JsonValueKind.Object);
        string? closeDeployment = terminal.TryGetProperty("deployment", out _) ? ModelNullableText(terminal, "deployment") : null;
        Require(Num(admission["close_sequence"]) == sequence && Str(admission["findings_sha256"]) == digest &&
            Str(admission["status"]) == Text(terminal, "status") && Str(admission["deployment"]) == Str(descriptor["deployment"]) &&
            Str(admission["deployment"]) == closeDeployment &&
            batch == Text(memory, "batch") && snapshot.Id == Text(memory, "snapshot"), "Retained batch differs from the journal close");
        CheckStore(root, store);
        return new(root, snapshot, stream, store, batch, cache, admission);
    }

    private static JsonObject ExportMemory(SqliteCommand cmd, LocalSnapshot snapshot, string stream, string batch, long version, JsonNode? comparison, bool withIds)
    {
        Require(version >= 2, "Local review memory contains no retained batches");
        Bind(cmd, "SELECT attempt_status FROM assessment_batches WHERE id=$p0 AND snapshot_id=$p1 AND inventory_fingerprint=$p2 AND stream=$p3",
            batch, snapshot.Id, snapshot.Inventory, stream);
        string status = cmd.ExecuteScalar() as string ?? throw new InvalidDataException("Retained batch does not match the current inventory and stream");
        string? deployment = null;
        if (HasMemoryTable(cmd, "review_batch_deployments"))
        {
            Bind(cmd, "SELECT deployment FROM review_batch_deployments WHERE batch_id=$p0", batch);
            deployment = cmd.ExecuteScalar() as string;
        }
        Require(!withIds || deployment == null, "The publication format requires a source-only review. Export the deployment-bound batch locally.");
        var dependencies = new JsonArray();
        if (version >= 4)
        {
            Bind(cmd, """
                SELECT a.decision_id,d.role,d.path,f.sha256 FROM batch_assessments b JOIN assessment_batches s ON s.id=b.batch_id
                JOIN assessments a ON a.id=b.assessment_id JOIN assessment_file_dependencies d ON d.assessment_id=a.id
                LEFT JOIN snapshot_inputs f ON f.snapshot_id=s.snapshot_id AND f.path=d.path
                WHERE b.batch_id=$p0 ORDER BY a.id,d.role,d.path
                """, batch);
            using var rows = cmd.ExecuteReader();
            while (rows.Read()) dependencies.Add((JsonNode)new JsonObject { ["decision_id"] = rows.GetString(0), ["role"] = rows.GetString(1),
                ["path"] = rows.GetString(2), ["sha256"] = rows.IsDBNull(3) ? null : rows.GetString(3) });
        }
        var result = new JsonObject { ["schema_version"] = 1, ["batch"] = batch, ["repository"] = Copy(snapshot.Repository), ["repository_id"] = snapshot.RepositoryId,
            ["snapshot_id"] = snapshot.Id, ["source_fingerprint"] = snapshot.Source, ["inventory_fingerprint"] = snapshot.Inventory, ["stream"] = stream,
            ["attempt_status"] = status, ["assessments"] = BatchAssessments(cmd, batch, withIds), ["file_dependencies"] = dependencies };
        if (SharingBinding(cmd, snapshot.Repository) is { } sharing) result["sharing"] = sharing;
        if (deployment != null) result["deployment"] = deployment;
        if (comparison != null) result["comparison"] = Copy(comparison);
        return result;
    }
}
