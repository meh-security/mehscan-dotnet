using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Mehscan;

internal sealed record ChangedRange(int Start, int End);
internal sealed record ChangedFile(string Path, string Status, string? PreviousPath = null, ChangedRange[]? ChangedLines = null);
internal sealed record ChangeComparison(string RequestedBase, string BaseCommit, string HeadCommit, string? RequestedTarget,
    string TargetCommit, string? MergeBaseCommit, bool WorkingTree);
internal sealed record ChangedSnapshot(string Mode, ChangeComparison? Comparison, ChangedFile[] Files, string Fingerprint)
{
    internal static readonly UTF8Encoding Utf8 = new(false, true);

    // The wire protocol orders UTF-8 paths by Unicode scalar value. UTF-16 ordinal order
    // places surrogate pairs before BMP characters in the range U+E000..U+FFFF.
    internal static readonly IComparer<string> PathOrder = Comparer<string>.Create((left, right) =>
    {
        int prefix = left.AsSpan().CommonPrefixLength(right);
        if (prefix == left.Length || prefix == right.Length) return left.Length.CompareTo(right.Length);
        static int Weight(char c) => char.IsHighSurrogate(c) ? c + 0x10000 : c;
        return Weight(left[prefix]).CompareTo(Weight(right[prefix]));
    });

    public static ChangedSnapshot FromList(string root, string list)
    {
        var changed = new Dictionary<string, ChangedFile>(StringComparer.Ordinal);
        var source = Utf8.GetString(File.ReadAllBytes(list)).AsSpan();
        foreach (var range in source.Split('\n'))
        {
            var trimmed = source[range].Trim();
            if (trimmed.IsEmpty || trimmed[0] == '#') continue;
            string input = trimmed.ToString().Replace(Path.DirectorySeparatorChar, '/');
            if (input.Split('/').Contains("..")) throw new ArgumentException($"Changed path escapes the scan root: {input}");
            if (Path.IsPathRooted(input) && !Path.IsPathFullyQualified(input)) throw new ArgumentException($"Ambiguous changed path: {input}");
            string full = Path.GetFullPath(input, root);
            string relative = ChangedPaths.Relative(root, full);
            if (relative == ".") throw new ArgumentException($"Invalid changed path: {input}");
            var kind = ChangedPaths.Kind(ChangedPaths.CheckedPath(root, relative));
            if (kind == PathKind.Link)
            {
                full = ChangedPaths.Resolve(full);
                ChangedPaths.Relative(root, full);
                kind = ChangedPaths.Kind(full);
            }
            changed[relative] = new(relative, kind == PathKind.File ? "unknown" : "deleted");
        }
        return Bind(root, changed.Values, null);
    }

    public static ChangedSnapshot Bind(string root, IEnumerable<ChangedFile> changes, ChangeComparison? comparison)
    {
        var files = changes.OrderBy(file => file.Path, PathOrder).ToArray();
        return new(comparison == null ? "file_list" : "git_diff", comparison, files, ContentFingerprint(root, files, captureLines: true));
    }

    public static string ContentFingerprint(string root, ChangedFile[] files, bool captureLines = false)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("mehscan-changed-content/v1\0"u8);
        for (int i = 0; i < files.Length; i++)
        {
            var file = files[i];
            string path = ChangedPaths.CheckedPath(root, file.Path);
            PathKind kind = ChangedPaths.Kind(path);
            byte[]? digest = null;
            int lines = 1;
            if (kind == PathKind.File)
            {
                using var stream = File.OpenRead(path);
                if (captureLines && file.Status == "untracked")
                {
                    using var sha = SHA256.Create();
                    using var hashing = new CryptoStream(stream, sha, CryptoStreamMode.Read);
                    lines = CountLines(hashing);
                    // Invalid UTF-8 can end line counting early. Finish hashing the same stream.
                    hashing.CopyTo(Stream.Null);
                    digest = sha.Hash!;
                }
                else digest = SHA256.HashData(stream);
            }
            if (captureLines && file.Status == "untracked") files[i] = file = file with { ChangedLines = [new(1, lines)] };
            AppendLengthAndBytes(hash, RecordBytes(file));
            switch (kind)
            {
                case PathKind.File:
                    hash.AppendData("file\0"u8);
                    hash.AppendData(digest!);
                    break;
                case PathKind.Missing: hash.AppendData("missing\0"u8); break;
                case PathKind.Directory: hash.AppendData("directory\0"u8); break;
                case PathKind.Link:
                    hash.AppendData("symlink\0"u8);
                    string target = ChangedPaths.LinkTarget(path);
                    AppendLengthAndBytes(hash, Utf8.GetBytes(target));
                    break;
                default: throw new IOException($"Unsupported filesystem object in changed snapshot: {file.Path}");
            }
        }
        return "changed-content-v1-" + Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    private static int CountLines(Stream stream)
    {
        using var reader = new StreamReader(stream, Utf8, detectEncodingFromByteOrderMarks: false, bufferSize: 64 * 1024, leaveOpen: true);
        Span<char> buffer = stackalloc char[4096];
        int lines = 0;
        char last = '\n';
        try
        {
            int n;
            while ((n = reader.Read(buffer)) > 0)
            {
                lines += buffer[..n].Count('\n');
                last = buffer[n - 1];
            }
        }
        catch (DecoderFallbackException) { return 1; }
        return Math.Max(1, lines + (last == '\n' ? 0 : 1));
    }

    private static void AppendLengthAndBytes(IncrementalHash hash, ReadOnlySpan<byte> bytes)
    {
        Span<byte> length = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(length, (ulong)bytes.Length);
        hash.AppendData(length);
        hash.AppendData(bytes);
    }

    // Snapshot identities use the reference compact JSON spelling, including raw UTF-8
    // for non-ASCII characters. Public output formatting is independent of these bytes.
    private static byte[] RecordBytes(ChangedFile file)
    {
        var json = new StringBuilder("{\"path\":");
        String(file.Path);
        json.Append(",\"status\":");
        String(file.Status);
        if (file.PreviousPath != null)
        {
            json.Append(",\"previous_path\":");
            String(file.PreviousPath);
        }
        if (file.ChangedLines is { Length: > 0 } ranges)
        {
            json.Append(",\"changed_lines\":[");
            for (int i = 0; i < ranges.Length; i++)
            {
                if (i > 0) json.Append(',');
                json.Append(CultureInfo.InvariantCulture, $"{{\"start\":{ranges[i].Start},\"end\":{ranges[i].End}}}");
            }
            json.Append(']');
        }
        return Utf8.GetBytes(json.Append('}').ToString());

        void String(string value) => AppendJsonString(json, value);
    }

    internal static void AppendJsonString(StringBuilder json, string value)
    {
        json.Append('"');
        foreach (char c in value)
        {
            switch (c)
            {
                case '"': json.Append("\\\""); break;
                case '\\': json.Append("\\\\"); break;
                case '\b': json.Append("\\b"); break;
                case '\f': json.Append("\\f"); break;
                case '\n': json.Append("\\n"); break;
                case '\r': json.Append("\\r"); break;
                case '\t': json.Append("\\t"); break;
                case < ' ': json.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:x4}"); break;
                default: json.Append(c); break;
            }
        }
        json.Append('"');
    }
}

internal enum PathKind { Missing, File, Directory, Link, Other }

internal static partial class ChangedPaths
{
    [LibraryImport("mehscan_syntax", EntryPoint = "mehscan_path_kind", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int UnixKind(string path);

    [LibraryImport("libc", EntryPoint = "readlink", StringMarshalling = StringMarshalling.Utf8)]
    private static unsafe partial nint ReadLink(string path, byte* buffer, nuint length);

    public static unsafe string LinkTarget(string path)
    {
        if (OperatingSystem.IsWindows())
            return new FileInfo(path).LinkTarget ?? throw new IOException($"Cannot read link {path}");
        for (int size = 256; ; size = checked(size * 2))
        {
            byte[] bytes = new byte[size];
            fixed (byte* buffer = bytes)
            {
                nint count = ReadLink(path, buffer, (nuint)size);
                if (count < 0) throw new IOException($"Cannot read link {path}");
                if (count < size) return ChangedSnapshot.Utf8.GetString(bytes.AsSpan(0, (int)count));
            }
        }
    }

    public static PathKind Kind(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            int kind = UnixKind(path);
            return kind < 0 ? throw new IOException($"Cannot inspect {path}") : (PathKind)kind;
        }
        FileAttributes attributes;
        try { attributes = File.GetAttributes(path); }
        catch (FileNotFoundException) { return PathKind.Missing; }
        catch (DirectoryNotFoundException) { return PathKind.Missing; }
        if (attributes.HasFlag(FileAttributes.ReparsePoint)) return PathKind.Link;
        if (attributes.HasFlag(FileAttributes.Directory)) return PathKind.Directory;
        return attributes.HasFlag(FileAttributes.Device) ? PathKind.Other : PathKind.File;
    }

    public static string Relative(string root, string path)
    {
        string relative = Path.GetRelativePath(root, path).Replace(Path.DirectorySeparatorChar, '/');
        if (Path.IsPathRooted(relative) || relative == ".." || relative.StartsWith("../", StringComparison.Ordinal))
            throw new ArgumentException($"Changed path resolves outside the scan root: {path}");
        return relative;
    }

    public static string Resolve(string path, int links = 0)
    {
        if (links > 40) throw new IOException($"Too many symbolic links in {path}");
        string resolved = Path.GetPathRoot(path)!;
        foreach (string part in path[resolved.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".") continue;
            if (part == "..")
            {
                resolved = Path.GetDirectoryName(resolved) ?? resolved;
                continue;
            }
            resolved = Path.Combine(resolved, part);
            if (Kind(resolved) != PathKind.Link) continue;
            string target = LinkTarget(resolved);
            resolved = Resolve(Path.Combine(Path.GetDirectoryName(resolved)!, target), links + 1);
        }
        return resolved;
    }

    public static string CheckedPath(string root, string relative)
    {
        if (Path.IsPathRooted(relative) || relative.Split('/').Any(part => part is "" or "." or ".."))
            throw new ArgumentException($"Invalid changed path: {relative}");
        string path = Path.Combine(root, relative);
        string parent = Resolve(Path.GetDirectoryName(path)!);
        Relative(root, parent);
        return Path.Combine(parent, Path.GetFileName(path));
    }
}
