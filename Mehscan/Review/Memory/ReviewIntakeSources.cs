using System.Security.Cryptography;
using System.Text;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed class IntakeSources(string root, LocalSnapshot snapshot)
    {
        private string? manifest;
        private string? head;
        private string? prefix;
        private bool gitRead;
        private readonly Dictionary<string, (string Digest, int Lines)?> files = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string?> blobs = new(StringComparer.Ordinal);
        private readonly Dictionary<string, byte[]?> rangeFiles = new(StringComparer.Ordinal);

        internal bool Matches(string revision)
        {
            if (revision == snapshot.Source) return true;
            if (revision.StartsWith("sha256:", StringComparison.Ordinal)) return revision == (manifest ??= Manifest());
            if (revision.Length is not (40 or 64) || !revision.All(char.IsAsciiHexDigit)) return false;
            if (!gitRead)
            {
                head = GitChanges.HeadCommit(root);
                if (head != null) prefix = GitChanges.RepositoryPrefix(root);
                gitRead = true;
            }
            return string.Equals(revision, head, StringComparison.OrdinalIgnoreCase);
        }

        internal (string Digest, int Lines)? FileAt(string revision, string path)
        {
            if (!Matches(revision) || !RelativeArtifactPath(path) || Str(snapshot.Files[path]) is not { } expected) return null;
            if (!files.TryGetValue(path, out var result))
            {
                try
                {
                    string file = ChangedPaths.CheckedPath(root, path);
                    if (ChangedPaths.Kind(file) == PathKind.File)
                    {
                        byte[] bytes = System.IO.File.ReadAllBytes(file);
                        if (Sha256(bytes) == expected) result = (expected, TextLines(bytes));
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { }
                files[path] = result;
            }
            if (result != null && string.Equals(revision, head, StringComparison.OrdinalIgnoreCase))
            {
                if (!blobs.TryGetValue(path, out var digest))
                    blobs[path] = digest = GitChanges.BlobSha256(root, head!, prefix is { Length: > 0 } ? prefix + "/" + path : path);
                if (digest != expected) return null;
            }
            return result;
        }

        internal string? RangeDigest(string path, int first, int last)
        {
            var range = SourceRange(path, first, last);
            return range == null ? null : Sha256(range.Value.Span);
        }

        internal ReadOnlyMemory<byte>? SourceRange(string path, int first, int last)
        {
            if (!RelativeArtifactPath(path) || Str(snapshot.Files[path]) is not { } expected) return null;
            if (!rangeFiles.TryGetValue(path, out var bytes))
            {
                try
                {
                    string file = ChangedPaths.CheckedPath(root, path);
                    if (ChangedPaths.Kind(file) == PathKind.File)
                    {
                        var read = System.IO.File.ReadAllBytes(file);
                        if (Sha256(read) == expected) bytes = read;
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { }
                rangeFiles[path] = bytes;
            }
            if (bytes == null || first < 1 || last < first || last > TextLines(bytes)) return null;
            ReadOnlySpan<byte> span = bytes;
            int start = 0, end = 0;
            for (int line = 1; line <= last; line++)
            {
                if (line == first) start = end;
                int newline = span[end..].IndexOf((byte)'\n');
                end = newline < 0 ? span.Length : end + newline + 1;
            }
            return bytes.AsMemory(start, end - start);
        }

        private string Manifest()
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            foreach (var (path, digest) in snapshot.Files.OrderBy(row => row.Key, ChangedSnapshot.PathOrder))
            {
                // A line-based manifest cannot represent a tab or newline in a path unambiguously.
                if (path.Any(c => c is '\t' or '\r' or '\n')) return "";
                hash.AppendData(Encoding.UTF8.GetBytes($"{path}\t{digest!.GetValue<string>()}\n"));
            }
            return "sha256:" + Convert.ToHexStringLower(hash.GetHashAndReset());
        }
    }

    private static bool RelativeArtifactPath(string path) =>
        !path.Any(c => c is ':' or '\\' || char.IsControl(c)) &&
        !path.Split('/').Any(segment => segment is "" or "." or "..");

    private static string Sha256(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    private static int TextLines(ReadOnlySpan<byte> bytes) =>
        bytes.IsEmpty ? 0 : bytes.Count((byte)'\n') + (bytes[^1] == '\n' ? 0 : 1);
}
