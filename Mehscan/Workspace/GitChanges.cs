using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace Mehscan;

internal static class GitChanges
{
    public static ChangedSnapshot Read(string root, string requestedBase, string? requestedTarget, bool mergeBase)
    {
        string topLevel = Text(root, "rev-parse", "--show-toplevel");
        string gitRoot = ChangedPaths.Resolve(topLevel.EndsWith('\n') ? topLevel[..^1] : topLevel);
        string prefix = ChangedPaths.Relative(gitRoot, root);
        prefix = prefix == "." ? "" : prefix + "/";
        string baseCommit = Commit(requestedBase);
        string head = Commit("HEAD");
        string target = requestedTarget == null ? head : Commit(requestedTarget);
        if (requestedTarget != null)
        {
            if (target != head) throw new ArgumentException("--target must match the checkout's HEAD");
            if (Fields(gitRoot, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none").Length > 0)
                throw new ArgumentException("--target requires a clean checkout, including nonignored untracked files");
        }
        if (Fields(gitRoot, "ls-files", "--unmerged", "-z").Length > 0)
            throw new ArgumentException("Cannot review an unresolved Git conflict");
        string? ancestor = null;
        if (mergeBase)
        {
            var bases = Text(gitRoot, "merge-base", "--all", baseCommit, target).Split('\n', StringSplitOptions.RemoveEmptyEntries);
            if (bases.Length != 1) throw new ArgumentException("Comparison requires exactly one merge base");
            ancestor = bases[0].TrimEnd('\r');
        }
        string[] endpoints = requestedTarget == null ? [ancestor ?? baseCommit] : [ancestor ?? baseCommit, target];
        var fields = Fields(gitRoot, ["diff", "--no-ext-diff", "--no-textconv", "--ignore-submodules=none", "--name-status",
            "-z", "--find-renames", ..endpoints, "--"]);
        var changed = new Dictionary<string, ChangedFile>(StringComparer.Ordinal);
        for (int i = 0; i < fields.Length;)
        {
            char code = fields[i++][0];
            if (i == fields.Length) throw new InvalidDataException("Incomplete Git change record");
            string? path = Inside(fields[i++]);
            if (code is 'R' or 'C')
            {
                if (i == fields.Length) throw new InvalidDataException("Incomplete Git rename record");
                string? destination = Inside(fields[i++]);
                if (destination != null) changed[destination] = new(destination, "renamed", path);
                else if (path != null) changed[path] = new(path, "deleted");
            }
            else if (path != null)
            {
                string status = code switch { 'A' => "added", 'D' => "deleted", 'M' or 'T' or 'U' => "modified", _ => "unknown" };
                changed[path] = new(path, status);
            }
        }
        if (requestedTarget == null)
        {
            foreach (var name in Fields(gitRoot, "ls-files", "--others", "--exclude-standard", "-z", "--"))
                if (Inside(name) is {} path) changed.TryAdd(path, new(path, "untracked"));
        }

        foreach (var item in changed.Values.ToArray())
        {
            if (item.Status is "untracked" or "deleted") continue;
            var ranges = Run(gitRoot, ["diff", "--no-ext-diff", "--no-textconv", "--unified=0", "--no-color",
                ..endpoints, "--", prefix + item.Path], ChangedRanges);
            if (ranges.Length > 0) changed[item.Path] = item with { ChangedLines = ranges };
        }
        var comparison = new ChangeComparison(requestedBase, baseCommit, head, requestedTarget, target, ancestor, requestedTarget == null);
        return ChangedSnapshot.Bind(root, changed.Values, comparison);

        string? Inside(string name) => name.StartsWith(prefix, StringComparison.Ordinal) ? name[prefix.Length..] : null;
        string Commit(string revision)
        {
            if (string.IsNullOrWhiteSpace(revision) || revision.StartsWith('-'))
                throw new ArgumentException("Git comparison requires a non-empty revision that does not start with '-'");
            return Text(gitRoot, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}").Trim();
        }
    }

    private static ChangedRange[] ChangedRanges(Stream stream)
    {
        List<ChangedRange> ranges = [];
        using var reader = new StreamReader(stream, Encoding.UTF8);
        while (reader.ReadLine() is {} line)
        {
            if (!line.StartsWith("@@ -", StringComparison.Ordinal)) continue;
            int plus = line.IndexOf(" +", StringComparison.Ordinal);
            if (plus < 0) continue;
            var range = line.AsSpan(plus + 2);
            int space = range.IndexOf(' ');
            if (space < 0) continue;
            range = range[..space];
            int comma = range.IndexOf(',');
            int count = 1;
            if (!int.TryParse(comma == -1 ? range : range[..comma], out int start) ||
                (comma >= 0 && !int.TryParse(range[(comma + 1)..], out count))) continue;
            if (count > 0) ranges.Add(new(start, checked(start + (count - 1))));
        }
        return ranges.ToArray();
    }

    private static string[] Fields(string root, params string[] args) =>
        Text(root, args).Split('\0', StringSplitOptions.RemoveEmptyEntries);

    internal static string RepositoryPrefix(string root)
    {
        try { return Text(Directory.Exists(root) ? root : Path.GetDirectoryName(root)!, "rev-parse", "--show-prefix").TrimEnd('\r', '\n', '/'); }
        catch (IOException) { return ""; }
    }

    internal static string? HeadCommit(string root)
    {
        try { return Text(root, "rev-parse", "--verify", "HEAD^{commit}").Trim(); }
        catch (IOException) { return null; }
    }

    internal static string? BlobSha256(string root, string revision, string path)
    {
        try
        {
            return Run(root, ["cat-file", "blob", revision + ":" + path],
                stream => Convert.ToHexStringLower(SHA256.HashData(stream)));
        }
        catch (IOException) { return null; }
    }

    internal static string BaseText(string root, string revision, string path)
    {
        string prefix = Text(root, "rev-parse", "--show-prefix").TrimEnd('\n', '\r');
        return Run(root, ["-c", "core.hooksPath=", "-c", "core.fsmonitor=false", "cat-file", "blob", revision + ":" + prefix + path], stream =>
        {
            const int limit = 10 * 1024 * 1024;
            using var bytes = new MemoryStream();
            byte[] buffer = new byte[32768];
            int n;
            while ((n = stream.Read(buffer)) != 0)
            {
                if (bytes.Length + n > limit) throw new InvalidDataException("Base source exceeds 10 MiB");
                bytes.Write(buffer, 0, n);
            }
            return ChangedSnapshot.Utf8.GetString(bytes.GetBuffer(), 0, (int)bytes.Length).Replace("\r\n", "\n", StringComparison.Ordinal);
        });
    }

    private static string Text(string root, params string[] args) => Run(root, args, stream =>
    {
        using var reader = new StreamReader(stream, ChangedSnapshot.Utf8, detectEncodingFromByteOrderMarks: false);
        return reader.ReadToEnd();
    });

    private static T Run<T>(string root, string[] args, Func<Stream, T> read)
    {
        var info = new ProcessStartInfo("git") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (var arg in (string[])["--literal-pathspecs", "-C", root, ..args]) info.ArgumentList.Add(arg);
        Process process;
        try { process = Process.Start(info) ?? throw new IOException("Could not start Git"); }
        catch (Win32Exception e) { throw new IOException("Could not start Git", e); }
        using (process)
        {
            var error = process.StandardError.ReadToEndAsync();
            T value = read(process.StandardOutput.BaseStream);
            process.WaitForExit();
            string message = error.GetAwaiter().GetResult().Trim();
            return process.ExitCode == 0 ? value : throw new IOException($"git {args[0]} failed: {message}");
        }
    }
}
