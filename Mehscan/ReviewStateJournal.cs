using System.Buffers;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32.SafeHandles;

namespace Mehscan;

internal static partial class ReviewBundles
{
    [LibraryImport("mehscan_syntax", EntryPoint = "mehscan_open_journal", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int OpenUnixJournal(string path, int writable, int create);
    [LibraryImport("mehscan_syntax", EntryPoint = "mehscan_sync_directory", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int SyncStateDirectory(string path);

    private static JsonObject Journal(string store, string key, bool history, string? operation = null, JsonObject? command = null, Action<LocalReviewState>? validate = null,
        Func<LocalReviewState, JsonObject>? project = null, ulong? through = null)
    {
        const long limit = 512L << 20;
        bool write = command != null, create = Str(command?["kind"]) == "claim";
        if (operation != null) Reporting.ProjectReceipt.ValidateLabel(operation, "operation key");
        if (create) PrivateDirectory(store);
        string path = Path.Combine(store, "transactions.jsonl");
        var kind = ChangedPaths.Kind(path);
        Require(kind == PathKind.File || create && kind == PathKind.Missing, "Expected a regular state journal file");
        var access = write ? FileAccess.ReadWrite : FileAccess.Read;
        using var handle = LockHandle(OperatingSystem.IsWindows() ?
            File.OpenHandle(path, create ? FileMode.OpenOrCreate : FileMode.Open, access, FileShare.ReadWrite) :
            new SafeFileHandle(OpenUnixJournal(path, write ? 1 : 0, create ? 1 : 0), true), path, write);
        using var file = new FileStream(handle, access);
        Require(file.Length <= limit, "State journal exceeds the size limit");
        var state = new LocalReviewState();
        string previous = "";
        var keys = new HashSet<string>(StringComparer.Ordinal);
        JsonObject? prior = null;
        foreach (var tx in Transactions(file))
        {
            if (tx == null || tx.Count != 7 || Str(tx["schema_version"]) != "1" || Num(tx["sequence"]) != state.Sequence + 1 ||
                Str(tx["previous_hash"]) != previous || Str(tx["operation_key"]) is not { } op || !keys.Add(op) ||
                tx["command"] is not JsonObject action || tx["result"] is not JsonObject result || Str(tx["hash"]) is not { } hash ||
                TransactionHash(state.Sequence + 1, previous, op, action, result) != hash)
                throw new InvalidDataException("State journal integrity or ordering check failed");
            var actual = state.Apply(action);
            Require(JsonNode.DeepEquals(actual, result), "State journal replay differs from the recorded receipt");
            state.Sequence++;
            previous = hash;
            if (op == operation) prior = tx;
            if (state.Sequence == through) break;
        }
        Require(through == null || through == state.Sequence, "State journal prefix does not exist");
        if (command == null)
        {
            state.OperationKeys = keys;
            return project?.Invoke(state) ?? state.View(key, history);
        }
        JsonObject resultNode;
        ulong sequence;
        bool replayed = prior != null;
        if (prior == null)
        {
            validate?.Invoke(state);
            resultNode = state.Apply(command);
            sequence = ++state.Sequence;
            var entry = new JsonObject { ["schema_version"] = "1", ["sequence"] = sequence, ["previous_hash"] = previous, ["operation_key"] = operation,
                ["command"] = command, ["result"] = resultNode, ["hash"] = TransactionHash(sequence, previous, operation!, command, resultNode) };
            byte[] bytes = Encoding.UTF8.GetBytes(WireJson(entry) + "\n");
            Require(file.Length + bytes.Length <= limit, "State journal exceeds the size limit");
            file.Seek(0, SeekOrigin.End);
            file.Write(bytes);
        }
        else
        {
            Require(JsonNode.DeepEquals(prior["command"], command), "Operation key belongs to a different command");
            if (prior["command"]!["work_package"] is {} original) command["work_package"] = Copy(original);
            sequence = Num(prior["sequence"])!.Value;
            resultNode = prior["result"]!.AsObject();
        }
        file.Flush(flushToDisk: true);
        if (!OperatingSystem.IsWindows() && SyncStateDirectory(store) != 0)
            throw new IOException("State directory sync failed. Retry with the same operation key.");
        return new() { ["sequence"] = sequence, ["replayed"] = replayed, ["currently_owned"] = state.IsOwned(key, command, resultNode), ["result"] = Copy(resultNode) };
    }

    private static IEnumerable<JsonObject?> Transactions(FileStream file)
    {
        byte[] buffer = new byte[65536];
        var line = new ArrayBufferWriter<byte>();
        int length;
        while ((length = file.Read(buffer)) > 0)
        {
            for (int start = 0; start < length;)
            {
                int end = System.Array.IndexOf(buffer, (byte)'\n', start, length - start);
                int count = (end < 0 ? length : end) - start;
                line.Write(buffer.AsSpan(start, count));
                if (end < 0) break;
                yield return JsonNode.Parse(line.WrittenSpan, documentOptions: new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 128 }) as JsonObject;
                line.ResetWrittenCount();
                start = end + 1;
            }
        }
        Require(line.WrittenCount == 0, "Torn state journal transaction");
    }

    private static string TransactionHash(ulong sequence, string previous, string operation, JsonObject command, JsonObject result) =>
        IdentityHash("mehscanStateTransaction/v1", new JsonArray((JsonNode)"1", (JsonNode)sequence, (JsonNode)previous, (JsonNode)operation, Copy(command), Copy(result)));

    private static string StateStreamKey(string repository, string name)
    {
        Reporting.ProjectReceipt.ValidateLabel(repository, "repository key");
        Reporting.ProjectReceipt.ValidateLabel(name, "stream");
        return IdentityHash("mehscanStateStream/v1", new JsonArray((JsonNode)repository, (JsonNode)name));
    }
}
