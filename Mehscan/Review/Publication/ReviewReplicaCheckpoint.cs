using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Turso;

namespace Mehscan;

internal static partial class ReviewBundles
{
    internal static JsonObject CheckpointReplica(string root, string replica, string remote, string key)
    {
        root = BoundRoot(root);
        replica = Path.GetFullPath(replica);
        ValidateRemote(remote);
        Require(!IsLocalFolderKey(key), "Memory sync requires a shared repository key");
        foreach (string suffix in ReplicaSidecars.Append(".lock")) CheckStore(root, replica + suffix);
        using var guard = AcquireStoreLock(replica + ".lock");
        BindReplica(root, replica, remote, key, bootstrap: false);
        var meta = ReadReplica(root, replica, key, (_, info, _) => JsonObject.Create(info)!);
        Require(Str(meta["remote_pull_protocol"]) == "pages" && meta["partial_bootstrap_server_revision"] == null, "Expected a full Turso page replica");
        if (TursoReplica.HasWalFrames(replica))
            ReplaceReplicaFiles(root, replica, remote, key, fresh =>
            {
                TursoReplica.PrepareCheckpoint(replica, fresh, meta);
                SaveProjectFile(fresh + "-info", JsonSerializer.SerializeToUtf8Bytes(meta, OutputContext.Default.JsonObject), false);
                return true;
            });
        return new() { ["status"] = "checkpointed" };
    }
}
