using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject RecordThreatModelCheckpoint(string root, JsonObject cache, JsonObject binding, string? memory,
        string journal, string key, ulong generation, string owner, string input, string operation, string? evidenceDirectory)
    {
        input = Path.GetFullPath(input);
        ProjectReceipt.Outside(root, input);
        byte[] bytes = ReadIntakeBytes(input, "Threat model checkpoint", MaxIntakeBytes);
        using var document = ParseIntake(bytes);
        var draft = document.RootElement;
        string inventory = Str(binding["inventory_input_fingerprint"])!;
        var snapshot = CaptureSources(root, cache, inventory);
        ValidateThreatModel(draft, Str(snapshot.Repository["repository_key"])!);
        var origin = draft.GetProperty("origin");
        Require(Text(origin, "kind") == "comprehensive_follow_up", "Expected a Comprehensive follow-up model");
        var checks = ModelRows(draft, "checks");
        var evidence = ModelRows(draft, "evidence");
        var flows = Array(draft, "flows").ToArray();
        string stage = Text(draft.GetProperty("scope"), "state");
        string? scopeDeployment = ModelNullableText(draft.GetProperty("scope"), "deployment");
        foreach (var check in checks.Values.Where(c => SettledModelStatus(Text(c, "status"))))
        {
            string? target = ModelNullableText(check, "deployment") ?? scopeDeployment;
            Require(target == null || target == Str(binding["deployment"]), "A checkpoint answer requires its bound deployment");
            var references = ModelStrings(check, "evidence_ids").Select(id => evidence[id]).ToArray();
            Require(!references.Any(e => e.TryGetProperty("withdrawn", out var withdrawn) && withdrawn.GetBoolean()),
                "A checkpoint answer cannot rely on withdrawn evidence");
            Require(target == null || references.Any(e => Text(e, "artifact") == "deployment" && ModelNullableText(e, "deployment") == target),
                "A checkpoint answer requires deciding evidence for its deployment");
        }
        Require(flows.Length > 0 && checks.Values.All(c => ModelStrings(c, "review_ids").All(id => binding["subjects"]![id] != null)),
            "A checkpoint requires modeled flows and review IDs from its inventory");
        Require(stage != "finished" || checks.Values.All(c => Text(c, "status") != "unstarted"),
            "A finished model must account for each check");
        foreach (var flow in flows)
        {
            string disposition = Text(flow, "disposition");
            string? expected = disposition == "exclude" ? "excluded" : disposition == "defer" ? "deferred" : null;
            Require(expected == null || ModelStrings(flow, "check_ids").All(id => Text(checks[id], "status") == expected),
                "An excluded or deferred flow needs corresponding check dispositions");
        }
        var source = new IntakeSources(root, snapshot);
        Require(source.Matches(Text(draft, "source_revision")), "Model checkpoint does not match the review source");
        if (evidenceDirectory != null)
        {
            evidenceDirectory = BoundRoot(evidenceDirectory);
            ProjectReceipt.Outside(root, evidenceDirectory);
            Require(Directory.Exists(evidenceDirectory), "Expected a model evidence directory");
        }
        var checkpoint = new JsonObject
        {
            ["model_id"] = Text(draft, "model_id"), ["revision"] = Text(draft, "revision"),
            ["parent_revision"] = ModelNullableText(draft, "parent_revision"), ["artifact_sha256"] = Sha256(bytes),
            ["source_fingerprint"] = snapshot.Source, ["state"] = stage, ["run_id"] = Text(origin, "run_id"),
            ["parent_attempt_id"] = Text(origin, "parent_attempt_id"), ["plan_id"] = Text(origin, "plan_id"),
            ["checkpoint_id"] = Text(origin, "checkpoint_id"),
            ["pending_check_ids"] = JsonStrings(checks.Values.Where(c => Text(c, "status") is "unstarted" or "deferred").Select(c => Text(c, "id")))
        };
        var action = new JsonObject
        {
            ["kind"] = "model_checkpoint", ["key"] = key, ["generation"] = generation, ["owner"] = owner,
            ["inventory_input_fingerprint"] = inventory, ["model"] = checkpoint
        };
        if (binding["deployment"] != null) action["deployment"] = Copy(binding["deployment"]);
        using var guard = LockKnowledgeStore(root, snapshot.Repository, ref memory);
        CheckStore(root, memory!);
        return Journal(journal, key, false, operation, action, state =>
        {
            state.CheckModelCheckpoint(key, action);
            // Commit the model before the journal can reference it. If the journal write is interrupted,
            // the same checkpoint can reuse the archived revision and complete the link.
            try
            {
                using var db = new SqliteConnection(new SqliteConnectionStringBuilder
                {
                    DataSource = memory, Pooling = false, ForeignKeys = true, Mode = SqliteOpenMode.ReadWriteCreate
                }.ToString());
                db.Open();
                using var tx = db.BeginTransaction(deferred: false);
                using var cmd = db.CreateCommand();
                cmd.Transaction = tx;
                SharingBinding(cmd, snapshot.Repository);
                if (Str(checkpoint["parent_revision"]) is {} parent)
                {
                    var saved = ReadModelRevision(cmd, snapshot.RepositoryId, Str(checkpoint["model_id"])!, parent) ??
                        throw new InvalidDataException("Checkpoint parent is missing from the model archive");
                    using var previous = ParseIntake(saved.Bytes);
                    var before = previous.RootElement;
                    Require(ModelRows(before, "checks").Keys.All(checks.ContainsKey) &&
                        ModelRows(before, "flows").Keys.All(ModelRows(draft, "flows").ContainsKey),
                        "A checkpoint must retain earlier flows and checks. Record an exclusion or deferral to account for scope changes.");
                }
                SaveModel(cmd, snapshot, source, input, bytes, draft, null, evidenceDirectory);
                tx.Commit();
            }
            catch (SqliteException e) { throw new InvalidDataException($"Local model checkpoint database: {e.Message}", e); }
        });
    }

    private sealed partial class LocalReviewState
    {
        internal void CheckModelCheckpoint(string key, JsonObject action)
        {
            if (!streams.TryGetValue(key, out var stream)) throw new InvalidDataException("Unknown state stream");
            ValidateModelCheckpoint(action, stream);
        }

        private static JsonObject ValidateModelCheckpoint(JsonObject action, StreamState stream)
        {
            var current = stream.Current;
            var model = Object(action, "model");
            var planned = current.Plans.LastOrDefault();
            Require(current.Status == "running" && current.Generation == Number(action, "generation") && current.Owner == String(action, "owner") &&
                JsonNode.DeepEquals(action["inventory_input_fingerprint"], current.Binding["inventory_input_fingerprint"]) &&
                JsonNode.DeepEquals(action["deployment"], current.Binding["deployment"]) &&
                Str(planned?["plan"]?["policy"]) == "comprehensive" && String(model, "run_id") == current.Id &&
                JsonNode.DeepEquals(model["source_fingerprint"], current.Binding["source_fingerprint"]),
                "Model checkpoint requires the owned Comprehensive generation and its inventory");
            var checkpoints = current.ModelCheckpoints;
            if (checkpoints.Count == 0)
            {
                bool activeExtension = current.Plans.Any(p => Str(p?["plan"]?["policy"]) == "value");
                string? parent = activeExtension ? current.Id : current.ModelParentAttempt;
                Require(parent != null && String(model, "parent_attempt_id") == parent &&
                    JsonNode.DeepEquals(model["plan_id"], planned!["plan_id"]) && model["parent_revision"] == null && Str(model["state"]) == "planned",
                    "First model checkpoint must bind the Value parent, current plan and a planned revision");
            }
            else
            {
                var last = checkpoints[^1]!;
                Require(Str(last["state"]) != "finished" && Str(model["state"]) != "planned" &&
                    JsonNode.DeepEquals(model["parent_revision"], last["revision"]) &&
                    new[] { "model_id", "parent_attempt_id", "plan_id" }.All(k => JsonNode.DeepEquals(model[k], last[k])) &&
                    checkpoints.All(p => !JsonNode.DeepEquals(p!["checkpoint_id"], model["checkpoint_id"])),
                    "Model checkpoint must extend the latest checkpoint of this plan with a new checkpoint ID");
            }
            return model;
        }

        internal WorkKnowledge ForCurrentModel(string key, WorkKnowledge selection)
        {
            string? active = streams.TryGetValue(key, out var stream) && stream.Current.ModelCheckpoints.Count > 0
                ? Str(stream.Current.ModelCheckpoints[^1]!["model_id"]) : null;
            return active == null ? selection : selection.WithoutModel(active);
        }

        internal void CheckCloseModel(string key, string? memory, JsonObject? cache)
        {
            if (!streams.TryGetValue(key, out var stream) || stream.Current.ModelCheckpoints.Count == 0) return;
            var checkpoint = stream.Current.ModelCheckpoints[^1]!;
            Require(Str(checkpoint["state"]) == "finished", "Finishing a modeled review requires its final model checkpoint");
            Require(memory != null && File.Exists(memory) && cache != null, "Finishing a modeled review requires its model archive");
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = memory, Pooling = false, Mode = SqliteOpenMode.ReadOnly
            }.ToString());
            db.Open();
            using var cmd = db.CreateCommand();
            var saved = HasMemoryTable(cmd, ModelTable) ? ReadModelRevision(cmd, Digest(WireJson(cache!["identity_catalog"]!["repository"]!)),
                String(checkpoint, "model_id"), String(checkpoint, "revision")) : null;
            Require(saved != null && saved.Digest == String(checkpoint, "artifact_sha256"), "Final model checkpoint is missing from the model archive");
        }
    }
}
