using System.Collections.Frozen;
using System.Text;

namespace Mehscan;

internal sealed record ScopeFile(string Path, string Reason);
internal sealed record ImpactScope(string Mode, string? Base, ChangeComparison? Comparison, string SnapshotFingerprint,
    string Strategy, string ResultPolicy, bool FullScan, int IncludedFileCount, ChangedFile[] ChangedFiles,
    ScopeFile[]? IncludedFiles, string[]? Reasons);

internal sealed record ChangeRequest(ChangedSnapshot Snapshot, string DiffMode)
{
    public static ChangeRequest? Read(Repository repo, Dictionary<string, string> options, string defaultMode = "full")
    {
        string? revision = options.GetValueOrDefault("--changed-from");
        string? list = options.GetValueOrDefault("--files-from");
        string? target = options.GetValueOrDefault("--target");
        bool mergeBase = options.ContainsKey("--merge-base");
        if (revision != null && list != null) throw new ArgumentException("--changed-from and --files-from cannot be used together");
        if ((target != null || mergeBase) && revision == null) throw new ArgumentException("--target and --merge-base require --changed-from");
        if (revision == null && list == null)
        {
            if (options.ContainsKey("--diff-mode")) throw new ArgumentException("--diff-mode requires --changed-from or --files-from");
            return null;
        }
        string mode = options.GetValueOrDefault("--diff-mode", defaultMode);
        if (mode is not ("full" or "impact" or "files")) throw new ArgumentException("--diff-mode must be full, impact, or files");
        if (!Directory.Exists(repo.Root)) throw new ArgumentException("Impact-aware scans require a directory root");
        string root = ChangedPaths.Resolve(repo.Root);
        var snapshot = revision != null ? GitChanges.Read(root, revision, target, mergeBase) : ChangedSnapshot.FromList(root, list!);
        return new(snapshot, mode);
    }

    public ImpactScope Plan(SourceFile[] files)
    {
        var changes = Snapshot.Files;
        var filePaths = files.Select(f => f.Relative).ToHashSet(StringComparer.Ordinal);
        var selected = changes.Where(c => filePaths.Contains(c.Path)).Select(c => new ScopeFile(c.Path, "changed")).ToList();
        if (DiffMode == "files") return Scope(changes.Length == 0 ? "no_changes" : "changed_files_only", "changed_files", selected,
            ["Whole existing changed files only; unchanged code is outside native analysis. A change pass and targeted context research are required to assess removed controls and cross-file effects; zero candidates is not a cleared diff."]);

        if (DiffMode == "full")
        {
            bool all = changes.Any(c => c.Status is "deleted" or "renamed" || ProjectWide(c.Path));
            return all ? Scope("full_scan_all_results", "all", null,
                ["a deletion, rename, project configuration, or central entrypoint change can affect unchanged code; all full-scan results are returned"])
                : Scope("full_scan_changed_results", "changed_locations", null,
                ["complete repository context was analyzed; results are limited to changed locations"]);
        }

        var reasons = new SortedSet<string>(ChangedSnapshot.PathOrder);
        if (changes.Length > 100) reasons.Add($"{changes.Length} changed files exceed the bounded impact limit of 100");
        foreach (var change in changes)
        {
            if (change.Status is "deleted" or "renamed")
                reasons.Add($"{change.Path} is {(change.Status == "deleted" ? "Deleted" : "Renamed")}; removed definitions or controls can affect unchanged callers");
            if (ProjectWide(change.Path)) reasons.Add($"{change.Path} is project-wide configuration or an entrypoint");
        }
        if (reasons.Count > 0) return Scope("full_fallback", "all", null, reasons.ToArray());
        if (changes.Length == 0) return Scope("no_changes", "impact_scope", selected, null);

        // Read each potential dependent at most once. For overlapping contexts, the first
        // change in path order takes precedence, with siblings before imports for a tie.
        var stems = changes.Select(c => Stem(c.Path)).ToArray();
        var changedPaths = selected.Select(f => f.Path).ToHashSet(StringComparer.Ordinal);
        var firstChange = new Dictionary<string, int>(StringComparer.Ordinal);
        for (int i = 0; i < changes.Length; i++) firstChange.TryAdd(Parent(changes[i].Path), i);
        foreach (var group in files.GroupBy(f => Parent(f.Relative)))
        {
            int sibling = group.Count() <= 20 ? firstChange.GetValueOrDefault(group.Key, changes.Length) : changes.Length;
            foreach (var file in group)
            {
                if (changedPaths.Contains(file.Relative)) continue;
                if (sibling > 0 && ImportsAny(file.FullPath, stems.AsSpan(0, sibling))) selected.Add(new(file.Relative, "direct_dependent"));
                else if (sibling < changes.Length) selected.Add(new(file.Relative, "same_directory_context"));
            }
        }
        if (selected.Count > 250 || (files.Length >= 20 && selected.Count * 2L > files.Length))
            return Scope("full_fallback", "all", null, [$"bounded expansion selected {selected.Count} of {files.Length} analyzable files"]);
        selected.Sort((a, b) => ChangedSnapshot.PathOrder.Compare(a.Path, b.Path));
        return Scope("changed_and_bounded_dependents", "impact_scope", selected, null);

        ImpactScope Scope(string strategy, string policy, List<ScopeFile>? included, string[]? why) =>
            new(Snapshot.Mode, Snapshot.Comparison?.RequestedBase, Snapshot.Comparison, Snapshot.Fingerprint, strategy, policy,
                included == null, included?.Count ?? files.Length, changes, included?.Count > 0 ? included.ToArray() : null, why);
    }

    private static string Parent(string path)
    {
        int slash = path.LastIndexOf('/');
        return slash < 0 ? "" : path[..slash];
    }
    private static string Stem(string path)
    {
        string name = Path.GetFileName(path);
        int dot = name.LastIndexOf('.');
        return dot > 0 ? name[..dot] : name;
    }

    private static readonly FrozenSet<string> ProjectFiles =
        ("package.json package-lock.json pnpm-lock.yaml yarn.lock tsconfig.json pom.xml build.gradle build.gradle.kts " +
        "settings.gradle settings.gradle.kts cargo.toml cargo.lock go.mod go.sum pyproject.toml requirements.txt poetry.lock " +
        "appsettings.json web.config server.ts server.js app.ts app.js startup.cs program.cs main.rs main.go")
        .Split(' ').ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static bool ProjectWide(string path)
    {
        string name = Path.GetFileName(path);
        return name.LastIndexOf('.') <= 0 || name.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase) ||
            name.EndsWith(".sln", StringComparison.OrdinalIgnoreCase) || ProjectFiles.Contains(name);
    }

    private static bool ImportsAny(string path, ReadOnlySpan<string> stems)
    {
        string source;
        try
        {
            if (new FileInfo(path).Length > 2 * 1024 * 1024) return false;
            source = ChangedSnapshot.Utf8.GetString(File.ReadAllBytes(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DecoderFallbackException) { return false; }
        foreach (var line in source.AsSpan().Split('\n'))
        {
            var trimmed = source.AsSpan()[line].TrimStart();
            if (!(trimmed.StartsWith("import ", StringComparison.Ordinal) || trimmed.StartsWith("from ", StringComparison.Ordinal) ||
                trimmed.StartsWith("use ", StringComparison.Ordinal) || trimmed.StartsWith("mod ", StringComparison.Ordinal) ||
                trimmed.StartsWith("#include", StringComparison.Ordinal) || trimmed.Contains("require(", StringComparison.Ordinal) ||
                trimmed.Contains("import(", StringComparison.Ordinal))) continue;
            foreach (var stem in stems)
                if (stem.Length > 0 && ContainsIdentifier(trimmed, stem)) return true;
        }
        return false;
    }

    private static bool ContainsIdentifier(ReadOnlySpan<char> line, string stem)
    {
        for (int at = 0; at < line.Length;)
        {
            int found = line[at..].IndexOf(stem, StringComparison.Ordinal);
            if (found < 0) break;
            int start = at + found;
            at = start + stem.Length;
            Rune.DecodeLastFromUtf16(line[..start], out var before, out _);
            Rune.DecodeFromUtf16(line[at..], out var after, out _);
            if (!Identifier(before) && !Identifier(after)) return true;
        }
        return false;
    }

    private static bool Identifier(Rune rune) => Rune.IsLetter(rune) || Rune.IsNumber(rune) || rune.Value is '_' or '$';
}
