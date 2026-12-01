using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Turso;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject PullProjectContext(string root, string replica, string remote, string key, LocalSnapshot snapshot,
        string stream, string? baseline, string? baseInventory)
    {
        string folder = Path.GetDirectoryName(replica)!;
        string scope = Digest(WireJson(new JsonArray("mehscan-project-view/v1", remote, key, snapshot.RepositoryId, snapshot.Id,
            snapshot.Inventory, stream, baseInventory == null ? null : new JsonArray(baseline, baseInventory))));
        string cached = Path.Combine(folder, "published-" + scope + ".json");
        try
        {
            CheckStore(root, replica);
            PrivateDirectory(folder);
            CheckStore(root, replica + ".lock");
            try
            {
                using var guard = AcquireStoreLock(replica + ".lock", nonblocking: true);
                BindReplica(root, replica, remote, key, bootstrap: true);
                if (File.Exists(replica))
                    ReadReplica(root, replica, key, (cmd, info, _) =>
                    {
                        Require(TursoReplica.PendingChanges(cmd, info) == 0, "project context replica contains unpublished writes");
                        return true;
                    });
                var watch = Stopwatch.StartNew();
                using var session = CreateTursoSession(remote, TimeSpan.FromSeconds(15));
                var (current, prior, initialized) = ReadPublishedContext(session, key, snapshot, stream, baseline, baseInventory);
                JsonObject? old;
                try { old = ReadView(); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { old = null; }
                bool changed = old != null && (!JsonNode.DeepEquals(old["context"],current) || !JsonNode.DeepEquals(old["baseline"],prior));
                long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                var stats = new JsonObject { ["cdc_operations"] = 0, ["main_wal_size"] = 0, ["revert_wal_size"] = 0,
                    ["last_pull_unix_time"] = now, ["last_push_unix_time"] = null, ["revision"] = session.Revision,
                    ["network_sent_bytes"] = session.Sent, ["network_received_bytes"] = session.Received };
                var receipt = new JsonObject { ["status"] = initialized ? "pulled" : "uninitialized", ["pull"] = new JsonObject {
                    ["status"] = "pulled", ["changed"] = changed, ["initialized"] = initialized, ["elapsed_ms"] = watch.ElapsedMilliseconds, ["sync"] = stats }, ["context"] = current };
                if (prior != null) receipt["baseline"] = prior;
                if (initialized)
                    try
                    {
                        var view = new JsonObject { ["scope"] = scope, ["fetched_at"] = now, ["context"] = Copy(current), ["baseline"] = Copy(prior) };
                        CheckStore(root, cached);
                        SaveProjectFile(cached, JsonSerializer.SerializeToUtf8Bytes(view, OutputContext.Default.JsonObject), true);
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { receipt["cache_error"] = e.Message; }
                return receipt;
            }
            catch (Exception e) when (e is StoreLockBusy or HttpRequestException or HttpIOException or OperationCanceledException)
            {
                string reason = e switch { StoreLockBusy => e.Message, OperationCanceledException => "project context pull timed out after 15 seconds",
                    _ => "project refresh failed: " + e.Message };
                var view = ReadView();
                if (view == null) return Unavailable(reason);
                long fetched = (long)view["fetched_at"]!;
                var result = new JsonObject { ["status"] = "cached", ["reason"] = reason, ["fetched_at"] = fetched,
                    ["age_seconds"] = Math.Max(0, DateTimeOffset.UtcNow.ToUnixTimeSeconds() - fetched), ["context"] = Copy(view["context"]) };
                if (view["baseline"] != null) result["baseline"] = Copy(view["baseline"]);
                return result;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or SqliteException or JsonException or
            InvalidOperationException or InvalidCastException or KeyNotFoundException or FormatException or OverflowException or IndexOutOfRangeException or ArgumentException)
        {
            return Unavailable(e.Message);
        }

        JsonObject? ReadView()
        {
            CheckStore(root, cached);
            if (!File.Exists(cached)) return null;
            try
            {
                using var input = File.OpenRead(cached);
                var view = JsonNode.Parse(input) as JsonObject;
                return view?["scope"]?.GetValue<string>() == scope && view["context"]?["authority"]?.GetValue<string>() == "upstream_context" &&
                    view["fetched_at"] is JsonValue t && t.TryGetValue<long>(out long fetched) && fetched >= 0 ? view : null;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException or FormatException) { return null; }
        }
        static JsonObject Unavailable(string reason) => new() { ["status"] = "unavailable", ["reason"] = reason };
    }

    private static void SaveProjectFile(string path, byte[] bytes, bool overwrite)
    {
        string staged = Path.Combine(Path.GetDirectoryName(path)!, ".mehscan-view-" + Guid.NewGuid().ToString("N"));
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var file = new FileStream(staged, options)) { file.Write(bytes); file.Flush(flushToDisk: true); }
            File.Move(staged, path, overwrite);
        }
        finally { File.Delete(staged); }
    }
}
