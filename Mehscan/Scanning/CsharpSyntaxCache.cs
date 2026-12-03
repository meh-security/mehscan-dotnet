using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using AstGrep;
using Mehscan.Reporting;

namespace Mehscan;

// Reuse only byte-relative syntax. Project indexing, rules and review admission run on every head.
internal sealed class CsharpSyntaxCache
{
    private const int DigestSize = 32, HeaderSize = 2 * DigestSize, MaxRowBytes = 32 * 1024 * 1024;
    private readonly string? directory;
    private int hits, parses, writeFailures;

    private CsharpSyntaxCache(string? directory) => this.directory = directory;

    internal static CsharpSyntaxCache? Open(string root, string? path, string? newOutput = null)
    {
        if (path == null) return null;
        string cacheRoot = ChangedPaths.Resolve(Path.GetFullPath(path));
        ProjectReceipt.Outside(root, cacheRoot);
        if (newOutput != null) ProjectReceipt.Outside(newOutput, cacheRoot);
        string? engine = ParserBinaryPath();
        string revision;
        try
        {
            if (engine == null) return new(null);
            using var stream = File.OpenRead(engine);
            revision = Convert.ToHexStringLower(SHA256.HashData(stream));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return new(null); }

        string directory = ChangedPaths.Resolve(Path.Combine(cacheRoot,
            $"csharp-syntax-v1-{RuntimeInformation.ProcessArchitecture}-{(BitConverter.IsLittleEndian ? "le" : "be")}-{revision}"));
        ProjectReceipt.Outside(root, directory);
        if (newOutput != null) ProjectReceipt.Outside(newOutput, directory);
        try
        {
            if (OperatingSystem.IsWindows()) Directory.CreateDirectory(directory);
            else Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            return new(directory);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return new(null); }
    }

    [UnconditionalSuppressMessage("SingleFile", "IL3000:Avoid accessing Assembly file path when publishing as a single file",
        Justification = "An empty assembly location selects the executable containing the bundled parser.")]
    private static string? ParserBinaryPath()
    {
        string location = typeof(SyntaxTree).Assembly.Location;
        return location.Length == 0 ? Environment.ProcessPath : location;
    }

    internal SyntaxTree Parse(byte[] source)
    {
        if (directory == null)
        {
            Interlocked.Increment(ref parses);
            return new(Language.Csharp, source);
        }

        Span<byte> digest = stackalloc byte[DigestSize];
        SHA256.HashData(source, digest);
        string path = Path.Combine(directory, Convert.ToHexStringLower(digest) + ".rows");
        if (ReadRows(path, digest, source.Length) is {} rows)
        {
            Interlocked.Increment(ref hits);
            return new(Language.Csharp, source, rows);
        }

        Interlocked.Increment(ref parses);
        var tree = new SyntaxTree(Language.Csharp, source);
        if (!WriteRows(path, digest, tree.Rows)) Interlocked.Increment(ref writeFailures);
        return tree;
    }

    internal JsonObject Summary() => new()
    {
        ["language"] = "csharp", ["available"] = directory != null, ["hits"] = hits,
        ["parses"] = parses, ["write_failures"] = writeFailures
    };

    private static SyntaxNode[]? ReadRows(string path, ReadOnlySpan<byte> digest, int sourceLength)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            long bytes = stream.Length - HeaderSize;
            int rowSize = Unsafe.SizeOf<SyntaxNode>();
            if (bytes <= 0 || bytes > MaxRowBytes || bytes % rowSize != 0) return null;
            Span<byte> header = stackalloc byte[HeaderSize];
            stream.ReadExactly(header);
            if (!header[..DigestSize].SequenceEqual(digest)) return null;
            var rows = GC.AllocateUninitializedArray<SyntaxNode>((int)(bytes / rowSize));
            var payload = MemoryMarshal.AsBytes(rows.AsSpan());
            stream.ReadExactly(payload);
            Span<byte> checksum = stackalloc byte[DigestSize];
            SHA256.HashData(payload, checksum);
            return header[DigestSize..].SequenceEqual(checksum) && ValidRows(rows, sourceLength) ? rows : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    private static bool ValidRows(ReadOnlySpan<SyntaxNode> rows, int sourceLength)
    {
        if (rows[0].Next != rows.Length) return false;
        int parent = -1;
        for (int i = 0; i < rows.Length; i++)
        {
            while (parent >= 0 && rows[parent].Next == i) parent = rows[parent].Parent;
            var row = rows[i];
            if (row.Parent != parent || row.Start < 0 || row.End < row.Start || row.End > sourceLength ||
                row.Next <= i || row.Next > (parent < 0 ? rows.Length : rows[parent].Next)) return false;
            if (row.Next > i + 1) parent = i;
        }
        return true;
    }

    private static bool WriteRows(string path, ReadOnlySpan<byte> digest, ReadOnlySpan<SyntaxNode> rows)
    {
        var payload = MemoryMarshal.AsBytes(rows);
        if (payload.Length > MaxRowBytes) return true;
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            Span<byte> checksum = stackalloc byte[DigestSize];
            SHA256.HashData(payload, checksum);
            using (var stream = new FileStream(temp, options))
            {
                stream.Write(digest);
                stream.Write(checksum);
                stream.Write(payload);
            }
            File.Move(temp, path, overwrite: true);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            try { File.Delete(temp); }
            catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException) { }
            return false;
        }
    }
}
