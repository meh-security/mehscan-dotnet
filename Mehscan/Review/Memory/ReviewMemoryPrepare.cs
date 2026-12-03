using System.Globalization;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed record RetainedDecisions(string Batch, ulong Generation, string Attempt, JsonArray Ids)
    {
        internal JsonObject Command(string key, string owner, JsonObject package) => new() { ["kind"] = "reuse", ["key"] = key, ["generation"] = Copy(package["payload"]!["generation"]),
            ["owner"] = owner, ["batch"] = Batch, ["previous_generation"] = Generation, ["previous_attempt"] = Attempt, ["decision_ids"] = Copy(Ids), ["work_package"] = Copy(package) };
    }

    private static RetainedDecisions? RetainedForWork(SqliteCommand cmd, LocalSnapshot snapshot, string stream, string? batch, string? deployment)
    {
        if (SchemaVersion(cmd) < 2)
        {
            Require(batch == null, "Memory store has no retained assessments");
            return null;
        }
        bool scoped = HasMemoryTable(cmd, "review_batch_deployments");
        string join = scoped ? " LEFT JOIN review_batch_deployments d ON b.id=d.batch_id" : "";
        string scope = scoped ? "COALESCE(d.deployment,'')" : "''";
        Bind(cmd, $"""
            SELECT b.id,b.attempt_status,b.generation,b.native_attempt FROM assessment_batches b{join}
            WHERE b.snapshot_id=$p0 AND b.inventory_fingerprint=$p1 AND b.stream=$p2 AND {scope}=$p4
                AND ($p3 IS NULL OR (b.id=$p3 AND b.attempt_status='finished')) ORDER BY b.generation DESC,b.id LIMIT 2
            """, snapshot.Id, snapshot.Inventory, stream, batch, deployment ?? "");
        ulong generation;
        string attempt;
        using (var rows = cmd.ExecuteReader())
        {
            if (!rows.Read())
            {
                Require(batch == null, "Retained finished batch does not match current inventory and stream");
                return null;
            }
            batch = rows.GetString(0);
            bool finished = rows.GetString(1) == "finished";
            generation = checked((ulong)rows.GetInt64(2));
            attempt = rows.GetString(3);
            Require(!rows.Read() || checked((ulong)rows.GetInt64(2)) != generation, "multiple retained batches match the latest generation");
            if (!finished) return null;
        }
        Bind(cmd, "SELECT a.decision_id FROM batch_assessments b JOIN assessments a ON a.id=b.assessment_id WHERE b.batch_id=$p0 ORDER BY a.decision_id", batch);
        var ids = new JsonArray();
        using (var rows = cmd.ExecuteReader()) while (rows.Read()) ids.Add((JsonNode)rows.GetString(0));
        return new(batch, generation, attempt, ids);
    }

    private static JsonObject? PriorDependencies(SqliteCommand cmd, LocalSnapshot snapshot, string stream, JsonNode payload)
    {
        var parents = payload["expected_parents"]!.AsObject().SelectMany(p => p.Value!.AsArray().Select(id => (Decision: Str(id)!, Review: p.Key))).ToLookup(p => p.Decision, p => p.Review);
        if (parents.Count == 0) return null;
        long version = SchemaVersion(cmd);
        if (version < 4) return null;
        Bind(cmd, """
            SELECT b.id,b.generation FROM assessment_batches b JOIN snapshots s ON s.id=b.snapshot_id JOIN dependency_batches d ON d.batch_id=b.id
            WHERE s.repository_id=$p0 AND b.stream=$p1 AND b.generation<CAST($p2 AS INTEGER) AND b.snapshot_id!=$p3 ORDER BY b.generation DESC,b.id LIMIT 2
            """, snapshot.RepositoryId, stream, IntegerText(payload["generation"]), snapshot.Id);
        string batch;
        using (var rows = cmd.ExecuteReader())
        {
            if (!rows.Read()) return null;
            batch = rows.GetString(0);
            long generation = rows.GetInt64(1);
            if (rows.Read() && rows.GetInt64(1) == generation) return null;
        }
        var comparison = CompareMemory(cmd, snapshot, stream, batch, version);
        var relevant = new JsonArray();
        foreach (var row in Objects(comparison["assessments"]))
        {
            string id = Str(row["decision_id"])!;
            if (!parents.Contains(id)) continue;
            var item = row.DeepClone().AsObject();
            item["current_review_ids"] = JsonStrings(parents[id]);
            foreach (string field in new[] { "files", "references", "decisive_ranges" })
                if (item[field] is JsonArray rows)
                {
                    for (int i = rows.Count - 1; i >= 0; i--) if (Str(rows[i]!["status"]) == "unchanged") rows.RemoveAt(i);
                    if (rows.Count == 0 && field == "decisive_ranges") item.Remove(field);
                }
            relevant.Add((JsonNode)item);
        }
        if (relevant.Count == 0) return null;
        comparison["assessments"] = relevant;
        return comparison;
    }

    internal static JsonObject PrepareMemory(bool prepare, Dictionary<string,string> options)
    {
        string Need(string option) => options.GetValueOrDefault(option) ?? throw new ArgumentException($"Expected {option}");
        string root = BoundRoot(Need("--source-root")), journal = Path.GetFullPath(Need("--state-store"));
        ProjectReceipt.Outside(root, journal);
        var cache = BoundProjectInventory(root, Need("--inventory"), out string input);
        var snapshot = CaptureSources(root, cache, input, retainSource: prepare);
        string stream = Need("--stream"), owner = Need("--owner");
        string? deployment = options.GetValueOrDefault("--deployment");
        if (deployment != null) ProjectReceipt.ValidateLabel(deployment, "deployment");
        string key = StateStreamKey(Str(snapshot.Repository["repository_key"])!, stream);
        string? store = options.GetValueOrDefault("--store");
        bool temporary = TemporaryMemory(options.GetValueOrDefault("--memory-mode"), store);
        var selection = WorkKnowledge.Empty;
        using var resources = new MemoryReadScope();
        string? unavailable = null;
        RetainedDecisions? batch = null;
        try
        {
            if (!temporary)
            {
                resources.Guard = LockKnowledgeStore(root, snapshot.Repository, ref store);
                if (File.Exists(store))
                {
                    resources.Open(store!);
                    selection = WorkKnowledge.Select(resources.Command!, root, snapshot, stream, deployment, cache["identity_catalog"]!["subjects"]!);
                    batch = RetainedForWork(resources.Command!, snapshot, stream, prepare ? null : Need("--batch"), deployment);
                }
                else Require(prepare, "Memory reuse requires an existing local database");
            }
        }
        catch (Exception e) when (prepare && MemoryUnavailable(e)) { unavailable = e.Message; }
        catch (SqliteException e) { throw new InvalidDataException(e.Message, e); }

        var binding = new JsonObject { ["inventory_input_fingerprint"] = input, ["subjects"] = Copy(cache["identity_catalog"]!["subjects"]) };
        if (deployment != null) binding["deployment"] = deployment;
        if (!prepare)
        {
            string path = Path.GetFullPath(Need("--work-package"));
            ProjectReceipt.Outside(root, path);
            var work = ReadWorkPackage(path);
            var payload = work["payload"]!.AsObject();
            Require(Str(payload["inventory_input_fingerprint"]) == input && JsonNode.DeepEquals(payload["repository"], snapshot.Repository) && payload["runtime"] != null && Str(payload["deployment"]) == deployment,
                "Memory reuse requires a runtime-bound work package for this repository and inventory");
            ValidateLiveRuntime(payload["runtime"], root, options);
            var action = batch!.Command(key, owner, work);
            return Journal(journal, key, false, Need("--operation-key"), action, state =>
            {
                var context = state.ForCurrentModel(key, selection).Context(payload, binding);
                Require(JsonNode.DeepEquals(context, payload["knowledge"]), "Applicable knowledge changed. Request fresh work.");
                if (context != null) action["work_package"]!["payload"]!["knowledge"] = context;
            });
        }

        Need("--skill-root");
        Require(ulong.TryParse(Need("--generation"), NumberStyles.None, CultureInfo.InvariantCulture, out ulong generation), "Invalid generation");
        string[]? requested = options.TryGetValue("--review-ids", out var list) ? list.Length == 0 ? [] : list.Split(',') : null;
        JsonObject Full(LocalReviewState state) => state.Work(key, generation, owner, binding, requested, false, null, false, selection);
        JsonObject Finish(LocalReviewState state, JsonObject package, JsonObject memory)
        {
            var work = state.RemainingWork(key, package, selection);
            memory["remaining_review_ids"] = Copy(work["payload"]!["review_ids"]);
            return new() { ["memory"] = memory, ["work_package"] = work };
        }
        JsonObject? actionToWrite = null;
        string? operation = null;
        var prepared = Journal(journal, key, false, project: state =>
        {
            var full = Full(state);
            ValidateLiveRuntime(full["payload"]!["runtime"], root, options);
            JsonObject memory;
            if (temporary) memory = new() { ["status"] = "skipped", ["reason"] = "temporary_mode" };
            else if (unavailable != null) memory = new() { ["status"] = "unavailable", ["reason"] = unavailable };
            else if (batch == null) memory = new() { ["status"] = "no_batch" };
            else
            {
                operation = IdentityHash("mehscanMemoryPrepare/v1", new JsonArray((JsonNode)key, (JsonNode)generation, Copy(full["package_id"]), (JsonNode)batch.Batch));
                var command = batch.Command(key, owner, full);
                bool append = state.OperationKeys!.Contains(operation);
                memory = new() { ["status"] = "no_eligible_decisions" };
                if (!append)
                {
                    try { append = state.Apply(command)["reused_review_ids"] is JsonArray { Count: > 0 }; }
                    catch (InvalidDataException e) { memory = new() { ["status"] = "incompatible", ["reason"] = e.Message }; }
                }
                if (append)
                {
                    actionToWrite = command;
                    return full;
                }
            }
            return Finish(state, full, memory);
        });
        if (actionToWrite != null)
        {
            var receipt = Journal(journal, key, false, operation, actionToWrite);
            var memory = receipt["result"]!.DeepClone().AsObject();
            memory["replayed"] = Copy(receipt["replayed"]);
            var original = prepared;
            prepared = Journal(journal, key, false, project: state =>
            {
                var current = Full(state);
                Require(JsonNode.DeepEquals(original["payload"]!["runtime"], current["payload"]!["runtime"]), "Runtime changed during memory preparation");
                return Finish(state, current, memory);
            });
        }
        if (Str(prepared["memory"]!["status"]) == "no_batch" && resources.Command != null)
        {
            try
            {
                if (PriorDependencies(resources.Command, snapshot, stream, prepared["work_package"]!["payload"]!) is {} prior)
                    prepared["memory"]!["prior_dependencies"] = prior;
            }
            catch (Exception e) when (MemoryUnavailable(e)) { prepared["memory"]!["prior_dependencies"] = new JsonObject { ["status"] = "unavailable", ["reason"] = e.Message }; }
        }
        return prepared;
    }

    private sealed class MemoryReadScope : IDisposable
    {
        internal Microsoft.Win32.SafeHandles.SafeFileHandle? Guard;
        private SqliteConnection? connection;
        private SqliteTransaction? transaction;
        internal SqliteCommand? Command;
        internal void Open(string store)
        {
            connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = store, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            connection.Open();
            transaction = connection.BeginTransaction(deferred: true);
            Command = connection.CreateCommand();
            Command.Transaction = transaction;
        }
        public void Dispose()
        {
            Command?.Dispose();
            transaction?.Dispose();
            connection?.Dispose();
            Guard?.Dispose();
        }
    }
}
