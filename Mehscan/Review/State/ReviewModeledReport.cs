using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static JsonObject ClosedFindingReport(string path, bool retainDecisions)
    {
        using var file = File.OpenRead(path);
        using var receipt = JsonDocument.Parse(file, new JsonDocumentOptions { AllowDuplicateProperties = false });
        var raw = receipt.RootElement;
        var binding = ClosedReport.ReadCloseBinding(raw);
        var report = ClosedReport.ReadReceipt(binding, retainDecisions);
        var terminal = raw.GetProperty("result");
        if (!terminal.TryGetProperty("threat_model", out var recorded)) return report;

        string projectPath = binding.Run;
        var descriptor = ProjectReceipt.Resolve(projectPath);
        var project = ProjectReceipt.Open(projectPath, descriptor);
        ClosedReport.CheckAdmittedProject(project, binding, "Close receipt differs from the admitted project");
        ulong sequence = Number(raw, "sequence");
        string stream = Str(descriptor["stream"])!, repository = Str(descriptor["repository_key"])!;
        string? deployment = Str(descriptor["deployment"]);
        var expected = JsonObject.Create(recorded.Clone()) ?? throw new InvalidDataException("Invalid model checkpoint in close receipt");
        Require(deployment == (terminal.TryGetProperty("deployment", out _) ? ModelNullableText(terminal, "deployment") : null),
            "Close receipt deployment differs from the admitted project");
        string key = StateStreamKey(repository, stream);
        var repositoryBinding = Journal(Str(descriptor["state_store"])!, key, false,
            project: state => state.ReportModelBinding(key, sequence, binding.Generation, Text(terminal, "status"),
                binding.Digest, project.Fingerprint, deployment, expected), through: sequence);
        string store = Str(descriptor["memory_store"])!;
        CheckStore(project.SourceRoot, store);
        try
        {
            using var memory = new MemoryReadScope();
            memory.Open(store);
            var cmd = memory.Command!;
            string repositoryId = Digest(WireJson(repositoryBinding));
            var saved = HasMemoryTable(cmd, ModelTable) ?
                ReadModelRevision(cmd, repositoryId, Str(expected["model_id"])!, Str(expected["revision"])) : null;
            Require(saved != null && saved.Digest == Str(expected["artifact_sha256"]) && saved.Source == Str(expected["source_fingerprint"]),
                "Closed model checkpoint differs from the model archive");
            using var data = ParseIntake(saved!.Bytes);
            var model = JsonObject.Create(data.RootElement.Clone())!;
            var scope = model["scope"]!;
            var evidence = Objects(model["evidence"]).ToDictionary(e => Str(e["id"])!, StringComparer.Ordinal);
            var counts = new JsonObject { ["satisfied"] = 0, ["violated"] = 0, ["excluded"] = 0, ["deferred"] = 0, ["unstarted"] = 0 };
            var checks = new JsonArray();
            foreach (var check in Objects(model["checks"]))
            {
                string? target = Str(check["deployment"]) ?? Str(scope["deployment"]);
                if (target != null && target != deployment) continue;
                string status = Str(check["status"])!;
                counts[status] = (int)counts[status]! + 1;
                var row = Pick(check, "id", "revision", "question", "status", "answer", "missing_fact", "review_ids");
                if (target != null) row["deployment"] = target;
                row["evidence"] = MapObjects(Words(check, "evidence_ids").Select(id => evidence[id].DeepClone().AsObject()));
                checks.Add((JsonNode)row);
            }
            report["modeled_review"] = new JsonObject
            {
                ["model_id"] = Copy(expected["model_id"]), ["revision"] = Copy(expected["revision"]),
                ["artifact_sha256"] = saved.Digest, ["deployment"] = deployment, ["state"] = Copy(expected["state"]),
                ["scope"] = Copy(scope["description"]), ["coverage_limits"] = Copy(scope["coverage_limits"]),
                ["stop_reason"] = Copy(scope["stop_reason"]), ["summary"] = counts, ["checks"] = checks
            };
            return report;
        }
        catch (SqliteException e) { throw new InvalidDataException($"Closed model archive: {e.Message}", e); }
    }

    private sealed partial class LocalReviewState
    {
        internal JsonObject ReportModelBinding(string key, ulong sequence, ulong generation, string status, string digest,
            string inventory, string? deployment, JsonObject checkpoint)
        {
            if (!streams.TryGetValue(key, out var stream)) throw new InvalidDataException("Unknown state stream");
            var attempt = stream.Current;
            Require(attempt.ClosedAt == sequence && attempt.Generation == generation && attempt.Status == status &&
                attempt.ReportDigest == digest && Str(attempt.Binding["inventory_input_fingerprint"]) == inventory &&
                Str(attempt.Binding["deployment"]) == deployment && attempt.ModelCheckpoints.Count > 0 &&
                JsonNode.DeepEquals(attempt.ModelCheckpoints[^1], checkpoint), "Model checkpoint differs from the journal close");
            return attempt.Binding["repository"]!.DeepClone().AsObject();
        }
    }
}
