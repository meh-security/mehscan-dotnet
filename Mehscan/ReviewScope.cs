using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static void ValidateScope(string path, byte[] bytes, JsonObject bundle, string? root)
    {
        if (bundle["impact_scope"] is not JsonObject scope) return;
        string filename = Path.GetFileName(path);
        string directory = Directory.GetParent(Path.GetFullPath(path))?.Parent?.FullName ?? throw new InvalidDataException("Missing changed-scope run directory");
        var requests = ValidateRunBinding(directory, scope, root);
        CheckRequestBytes(requests, filename, bytes);
        var manifest = FindingContract.ReadReview(Read(Path.Combine(directory, "manifest.json")), "PathReviewBundleManifest");
        Require(JsonNode.DeepEquals(scope, manifest["impact_scope"]) && Str(manifest["job_fingerprint"]) == Str(bundle["job_fingerprint"]) &&
            Objects(manifest["bundles"]).Any(b => Str(b["filename"]) == filename && Str(b["bundle_fingerprint"]) == Str(bundle["bundle_fingerprint"]) &&
            JsonNode.DeepEquals(b["review_ids"], bundle["review_ids"])), "Changed-scope request does not match its manifest");
    }

    private static JsonElement ValidateRunBinding(string directory, JsonObject scope, string? root)
    {
        if (root == null) throw new InvalidDataException("Changed-scope reviews require --source-root");
        root = BoundRoot(root);
        CheckSnapshot(scope, root);
        var binding = Read(Path.Combine(directory, "input-binding.json"));
        Require(binding.ValueKind == JsonValueKind.Object && binding.EnumerateObject().All(p => p.Name is "input_fingerprint" or "source_fingerprint" or "requests"),
            "Invalid changed-scope input binding");
        if (binding.TryGetProperty("input_fingerprint", out var input))
            Require(input.ValueKind is JsonValueKind.String or JsonValueKind.Null, "Invalid inventory input fingerprint");
        var requests = Typed(binding, "requests", JsonValueKind.Object);
        Require(requests.EnumerateObject().All(p => p.Value.ValueKind == JsonValueKind.String), "Invalid request digest in input binding");
        Require(Text(binding, "source_fingerprint") == RepositoryFingerprint(root), "Source files no longer match the saved review");
        return requests;
    }

    private static void CheckSnapshot(JsonObject scope, string root)
    {
        var files = scope["changed_files"].Deserialize(OutputContext.Default.ChangedFileArray)!;
        if (Str(scope["snapshot_fingerprint"]) is {} fingerprint)
            Require(ChangedSnapshot.ContentFingerprint(root, files) == fingerprint, "Changed-path contents no longer match the run");
        if (scope["comparison"] is {} comparison)
        {
            var stored = comparison.Deserialize(OutputContext.Default.ChangeComparison)!;
            var current = GitChanges.Read(root, stored.RequestedBase, stored.RequestedTarget, stored.MergeBaseCommit != null);
            Require(current.Comparison == stored && JsonNode.DeepEquals(JsonSerializer.SerializeToNode(current.Files, OutputContext.Default.ChangedFileArray), scope["changed_files"]),
                "Git endpoints or changed files no longer match the run");
        }
    }

    private static void CheckRequestBytes(JsonElement requests, string filename, byte[] bytes) =>
        Require(Text(requests, filename) == Convert.ToHexStringLower(SHA256.HashData(bytes)), "Request bytes do not match the saved run");

    private static string RepositoryFingerprint(string root) => RepositoryFingerprint(new Repository(root).Discover(), null);

    private static string RepositoryFingerprint(IEnumerable<SourceFile> files, IncrementalHash? structural, JsonObject? hashes = null, Dictionary<string, byte[]>? captured = null)
    {
        ulong hash = 0xcbf29ce484222325;
        foreach (var file in files.Where(Repository.IsReviewText).OrderBy(f => f.Relative, ChangedSnapshot.PathOrder))
        {
            byte[] bytes;
            try { bytes = SourceText.ReadBytes(file); }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException) { continue; }
            captured?.Add(file.Relative, bytes);
            if (hashes != null) hashes[file.Relative] = Convert.ToHexStringLower(SHA256.HashData(bytes));
            Append(ChangedSnapshot.Utf8.GetBytes(file.Relative));
            Append(bytes);
        }
        return hash.ToString("x16", System.Globalization.CultureInfo.InvariantCulture);
        void Append(ReadOnlySpan<byte> bytes)
        {
            if (structural != null)
            {
                Span<byte> length = stackalloc byte[8];
                BinaryPrimitives.WriteUInt64LittleEndian(length, (ulong)bytes.Length);
                structural.AppendData(length);
                structural.AppendData(bytes);
            }
            foreach (byte b in bytes) hash = unchecked((hash ^ b) * 0x100000001b3);
            hash = unchecked((hash ^ 0xff) * 0x100000001b3);
        }
    }
}
