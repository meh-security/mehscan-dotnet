using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private const string LeadMatchTable = "review_lead_matches";

    internal static JsonObject LeadMatch(string projectRun, string artifact, string? input, string? output)
    {
        Require(input != null || output == null, "--output requires a lead match input");
        var project = ProjectReceipt.Resolve(projectRun);
        Require(Str(project["memory"]?["reason"]) != "temporary_mode", "Lead matching requires persistent review memory");
        string root = BoundRoot(Str(project["source_root"])!), inventory = Str(project["inventory"])!;
        string journal = Str(project["state_store"])!, stream = Str(project["stream"])!;
        string? store = Str(project["memory_store"]), deployment = Str(project["deployment"]);
        var cache = BoundProjectInventory(root, inventory, out string fingerprint);
        Require(Str(project["inventory_fingerprint"]) == fingerprint, "Lead matching inventory differs from its project receipt");
        var snapshot = CaptureSources(root, cache, fingerprint);
        using var guard = LockKnowledgeStore(root, snapshot.Repository, ref store);
        CheckStore(root, store!);
        Require(File.Exists(store), "Lead matching requires an imported SARIF artifact");
        try
        {
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = store, Pooling = false, ForeignKeys = true,
                Mode = input == null ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWrite
            }.ToString());
            db.Open();
            using var tx = db.BeginTransaction(deferred: input == null);
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            SharingBinding(cmd, snapshot.Repository);
            var report = ListLeadArtifacts(cmd, snapshot, new IntakeSources(root, snapshot), artifact);
            var candidates = LeadCandidates(cache, report);
            var recorded = ReadLeadReceipts(cmd, snapshot, stream, deployment);
            if (input == null)
            {
                report["inventory_fingerprint"] = fingerprint;
                report["candidates"] = candidates;
                report["match_receipts"] = MapObjects(recorded.Where(r => Str(r["artifact_sha256"]) == artifact).Select(r => Copy(r)!.AsObject()));
                return report;
            }

            byte[] bytes = ReadIntakeBytes(input, "Lead match input", MaxIntakeBytes);
            using var document = ParseIntake(bytes);
            var request = document.RootElement;
            ContractFields(request, "schema_version", "inventory_fingerprint", "reviewer", "matches");
            Require(Number(request, "schema_version") == 1 && Text(request, "inventory_fingerprint") == fingerprint,
                "Lead match input must name the current inventory and schema version 1");
            string reviewer = Text(request, "reviewer");
            ProjectReceipt.ValidateLabel(reviewer, "lead reviewer");
            Require(reviewer != "mehscan:review", "Lead matching requires an attributed reviewer");
            string id = MemoryHash("review-lead-match-batch/v1", snapshot.RepositoryId, stream, artifact, fingerprint, Sha256(bytes));
            if (deployment != null) id = MemoryHash("review-deployment-lead-match/v1", id, deployment);
            var prior = recorded.FirstOrDefault(r => Str(r["batch_id"]) == id);
            var (rows, proposals) = PrepareLeadMatches(report, candidates, request, reviewer, id);
            Require((proposals.Count == 0) == (output == null), "New source questions require --output NEW_DIR");

            JsonObject target = cache;
            string targetFingerprint = fingerprint;
            if (output != null)
            {
                var plan = BuildSourcePlan(root, cache, fingerprint, [], false);
                var source = new JsonObject { ["plan"] = plan, ["proposals"] = proposals, ["inspected"] = new JsonArray() };
                var (inspected, questions, evidence) = ValidateSourceAdmission(root, cache, fingerprint, source);
                var admitted = AdmitSourceQuestions(root, output, cache, fingerprint, inspected, questions, evidence, replayOutput: true);
                target = BoundProjectInventory(root, output, out targetFingerprint);
                foreach (var row in rows.Where(r => Str(r["disposition"]) == "open"))
                    row["review_id"] = Copy(admitted["mapping"]![Str(row["proposal_key"])!]);
            }
            var subjects = target["identity_catalog"]!["subjects"]!;
            foreach (var row in rows)
            {
                row.Remove("proposal_key");
                if (Str(row["review_id"]) is {} review) row["subject_key"] = Copy(subjects[review]!["subject_key"]);
            }
            string? derivedProject = output == null ? null : BindLeadProject(root, output, targetFingerprint, stream, journal, store!, deployment);
            if (prior != null)
            {
                Require(Str(prior["result_inventory_fingerprint"]) == targetFingerprint, "Lead match retry produced a different inventory");
                var replay = (JsonObject)prior.DeepClone();
                replay["replayed"] = true;
                if (derivedProject != null) replay["project_run"] = derivedProject;
                return replay;
            }

            var selection = WorkKnowledge.Select(cmd, root, snapshot, stream, deployment, subjects);
            AddLeadDecisions(journal, snapshot, stream, target, rows, selection, deployment);
            var open = rows.Where(row => Str(row["status"]) is "open" or "needs_reassessment")
                .Select(row => Str(row["review_id"])!).Distinct(StringComparer.Ordinal).Order(ChangedSnapshot.PathOrder);
            var receipt = new JsonObject
            {
                ["schema_version"] = 1, ["batch_id"] = id, ["artifact_sha256"] = artifact, ["source_fingerprint"] = snapshot.Source,
                ["inventory_fingerprint"] = fingerprint, ["result_inventory_fingerprint"] = targetFingerprint,
                ["matches"] = MapObjects(rows), ["open_review_ids"] = JsonStrings(open)
            };
            if (deployment != null) receipt["deployment"] = deployment;
            InstallMemorySql(cmd, "lead-matches");
            Execute(cmd, "INSERT INTO review_lead_matches VALUES ($p0,$p1,$p2,$p3,$p4,$p5)",
                snapshot.RepositoryId, snapshot.Source, stream, id, artifact, WireJson(receipt));
            tx.Commit();
            receipt["replayed"] = false;
            if (derivedProject != null) receipt["project_run"] = derivedProject;
            return receipt;
        }
        catch (SqliteException e) { throw new InvalidDataException($"Local lead matching database: {e.Message}", e); }
    }

    private static string BindLeadProject(string root, string output, string fingerprint, string stream, string journal, string store, string? deployment)
    {
        string path = Path.Combine(Path.GetFullPath(output), "project-run.json");
        if (!File.Exists(path)) return Str(BindProject(root, output, stream, journal, store, null, deployment)["project_run"])!;
        var existing = ProjectReceipt.Resolve(path);
        Require(Str(existing["inventory_fingerprint"]) == fingerprint && Str(existing["source_root"]) == root &&
            Str(existing["stream"]) == stream && Str(existing["state_store"]) == journal && Str(existing["memory_store"]) == store && Str(existing["deployment"]) == deployment &&
            Str(existing["memory"]?["reason"]) != "temporary_mode", "Existing project differs from this lead match");
        return path;
    }

    private static JsonObject[] ReadLeadReceipts(SqliteCommand cmd, LocalSnapshot snapshot, string stream, string? deployment)
    {
        if (!HasMemoryTable(cmd, LeadMatchTable)) return [];
        Bind(cmd, """
            SELECT receipt_json FROM review_lead_matches WHERE repository_id=$p0 AND source_fingerprint=$p1 AND stream=$p2
            ORDER BY batch_id
            """, snapshot.RepositoryId, snapshot.Source, stream);
        var receipts = new List<JsonObject>();
        using var rows = cmd.ExecuteReader();
        while (rows.Read())
        {
            var receipt = JsonNode.Parse(rows.GetString(0))!.AsObject();
            if (Str(receipt["deployment"]) == deployment) receipts.Add(receipt);
        }
        return receipts.ToArray();
    }
}
