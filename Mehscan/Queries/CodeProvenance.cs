using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Mehscan;

internal sealed record ProvenanceCandidate(string Path, string SuggestedLane, string EvidenceKind, string EvidencePath,
    string EvidenceSha256, string Detail, int Line = 1, string EvidenceHashScope = "file", string[]? Sources = null,
    int UnresolvedSources = 0, string[]? UnresolvedReferences = null, bool SourcesTruncated = false);

internal sealed record ProvenanceReport(string Root, string Operation, bool CandidatesOnly, int ScannedFiles,
    int HeaderFilesInspected, bool InventoryScopeOnly, List<string> ExcludedSubtrees, int CandidateCount,
    bool Truncated, ProvenanceCandidate[] Candidates, int SkippedInputs, List<string> Diagnostics);

internal static class CodeProvenance
{
    public static ProvenanceReport Inspect(Repository repo, string? prefix, int limit, string? inventory)
    {
        if (limit is < 1 or > 1000) throw new ArgumentException("provenance limit must be between 1 and 1000");
        var selected = inventory == null ? null : InventoryPaths(inventory);
        List<string> excluded = [], diagnostics = [];
        var files = repo.DiscoverTextScope(prefix, excluded);
        var paths = files.Select(f => f.Relative).ToHashSet(StringComparer.Ordinal);
        var candidates = new List<ProvenanceCandidate>();
        int headers = 0, skipped = 0;
        foreach (var file in files)
        {
            var name = Path.GetFileName(file.Relative);
            try
            {
                if (name == "package.json" || name.EndsWith(".map", StringComparison.Ordinal))
                {
                    var bytes = Read(file.FullPath, 2 * 1024 * 1024, prefixOnly: false);
                    using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 128 });
                    ReadManifest(file.Relative, json.RootElement, Convert.ToHexStringLower(SHA256.HashData(bytes)), paths, candidates);
                }
                else if ((selected == null || selected.Contains(file.Relative)) && Path.GetExtension(name) is
                    ".js" or ".jsx" or ".mjs" or ".cjs" or ".ts" or ".tsx" or ".cs" or ".go" or ".rs" or ".py" or
                    ".java" or ".kt" or ".c" or ".h" or ".cpp" or ".php" or ".vue" or ".svelte")
                {
                    headers++;
                    ReadHeader(file, candidates);
                }
            }
            catch (Exception e) when (e is JsonException or InvalidDataException or IOException or UnauthorizedAccessException)
            {
                skipped++;
                if (diagnostics.Count < 20) diagnostics.Add($"{file.Relative}: {(e is JsonException ? "invalid JSON" : e.Message)}");
            }
        }
        var order = ChangedSnapshot.PathOrder;
        var sorted = candidates.Where(c => selected == null || selected.Contains(c.Path))
            .DistinctBy(c => (c.Path, c.EvidenceKind, c.EvidencePath, c.Detail))
            .OrderBy(c => c.Path, order).ThenBy(c => c.EvidenceKind, order).ThenBy(c => c.EvidencePath, order)
            .ThenBy(c => c.Detail, order).ToArray();
        return new(".", "code_provenance", true, files.Count, headers, selected != null,
            excluded, sorted.Length, sorted.Length > limit, sorted.Take(limit).ToArray(), skipped, diagnostics);
    }

    private static byte[] Read(string path, int limit, bool prefixOnly)
    {
        using var stream = File.OpenRead(path);
        int size = (int)Math.Min(stream.Length, limit);
        byte[] bytes = new byte[size];
        int read = stream.ReadAtLeast(bytes, size, false);
        if (!prefixOnly && stream.ReadByte() != -1) throw new InvalidDataException("exceeds 2 MiB input bound");
        return read == size ? bytes : bytes[..read];
    }

    private static HashSet<string> InventoryPaths(string directory)
    {
        using var stream = File.OpenRead(Path.Combine(directory, "inventory.json"));
        using var json = JsonDocument.Parse(stream);
        var entries = Property(json.RootElement, "entries");
        if (entries.ValueKind != JsonValueKind.Array) throw new InvalidDataException("inventory entries are missing");
        return entries.EnumerateArray().Select(entry => String(Property(entry, "path"))
            ?? throw new InvalidDataException("inventory entry path is missing")).ToHashSet(StringComparer.Ordinal);
    }

    private static JsonElement Property(JsonElement value, string key) =>
        value.ValueKind == JsonValueKind.Object && value.TryGetProperty(key, out var child) ? child : default;
    private static string? String(JsonElement value) => value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string? Resolve(string parent, string reference, HashSet<string> files)
    {
        reference = reference.Replace('\\', '/');
        if (reference.StartsWith('/') || reference.AsSpan().ContainsAny(":?#%$")) return null;
        var parts = new List<string>(parent.Split('/', StringSplitOptions.RemoveEmptyEntries));
        foreach (string part in reference.Split('/'))
        {
            if (part is "" or ".") continue;
            if (part != "..") parts.Add(part);
            else if (parts.Count == 0) return null;
            else parts.RemoveAt(parts.Count - 1);
        }
        string path = string.Join('/', parts);
        return files.Contains(path) ? path : null;
    }

    private static void ReadManifest(string path, JsonElement json, string hash, HashSet<string> files, List<ProvenanceCandidate> output)
    {
        int slash = path.LastIndexOf('/');
        string parent = slash >= 0 ? path[..slash] : "";
        string? Target(string reference) => Resolve(parent, reference, files);
        if (Path.GetFileName(path) == "package.json")
        {
            foreach (var field in new[] { "main", "bin" })
            {
                var value = Property(json, field);
                if (String(value) is {} entry) AddEntry(entry);
                else if (value.ValueKind == JsonValueKind.Object)
                    foreach (var p in value.EnumerateObject()) if (String(p.Value) is {} text) AddEntry(text);

                void AddEntry(string entry)
                {
                    if (Target(entry) is {} target) output.Add(new(target, "application", "package_entry", path, hash,
                        $"package {field} entry; inspect deployment/use"));
                }
            }
            var scripts = Property(json, "scripts");
            if (scripts.ValueKind != JsonValueKind.Object) return;
            foreach (var script in scripts.EnumerateObject())
            {
                string name = script.Name;
                bool build = name is "build" or "prebuild" or "postbuild" or "prepare" or "generate" ||
                    name.StartsWith("build:", StringComparison.Ordinal) || name.StartsWith("generate:", StringComparison.Ordinal);
                if ((!build && name is not ("start" or "dev" or "serve")) || String(script.Value) is not {} command) continue;
                foreach (string word in command.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                {
                    string token = word.Trim('\'', '"');
                    if (!token.AsSpan().ContainsAny("$*`;&|") && Target(token) is {} target)
                        output.Add(new(target, build ? "build" : "application", "package_script", path, hash,
                            $"package scripts.{name} directly references this file"));
                }
            }
            return;
        }
        var version = Property(json, "version");
        if (version.ValueKind != JsonValueKind.Number || !version.TryGetUInt64(out var v) || v != 3) return;
        string? artifact;
        if (String(Property(json, "file")) is {} file) artifact = Target(file);
        else
        {
            string stem = path[..^4];
            string[] available = new[] { stem, stem + ".js", stem + ".css" }.Where(files.Contains).ToArray();
            artifact = available.Length == 1 ? available[0] : null;
        }
        if (artifact == null) return;
        string? root = String(Property(json, "sourceRoot"));
        List<string> found = [], missing = [];
        int unresolved = 0;
        bool truncated = false;
        var sources = Property(json, "sources");
        if (sources.ValueKind == JsonValueKind.Array)
            foreach (var value in sources.EnumerateArray())
            {
                string? reference = String(value);
                if (reference != null && Target(string.IsNullOrEmpty(root) ? reference : root + "/" + reference) is {} resolved)
                {
                    if (found.Count < 8) found.Add(resolved);
                    else truncated = true;
                }
                else
                {
                    unresolved++;
                    if (missing.Count < 8) missing.Add(FirstScalars(reference ?? "invalid source reference", 256));
                    else truncated = true;
                }
            }
        output.Add(new(artifact, "generated", "source_map", path, hash,
            "Source-map relationship; original existence does not prove artifact equivalence",
            Sources: found.Count > 0 ? found.Distinct().Order(ChangedSnapshot.PathOrder).ToArray() : null,
            UnresolvedSources: found.Count == 0 ? Math.Max(1, unresolved) : unresolved,
            UnresolvedReferences: missing.Count == 0 ? null : missing.ToArray(), SourcesTruncated: truncated));
    }

    private static string FirstScalars(string value, int limit)
    {
        if (value.Length <= limit) return value;
        int length = 0;
        foreach (var rune in value.EnumerateRunes())
        {
            if (limit-- == 0) break;
            length += rune.Utf16SequenceLength;
        }
        return value[..length];
    }

    private static void ReadHeader(SourceFile file, List<ProvenanceCandidate> output)
    {
        var bytes = Read(file.FullPath, 8192, prefixOnly: true);
        var lines = Encoding.UTF8.GetString(bytes).Split('\n', 21);
        int generated = 0, url = 0;
        bool copyright = false;
        for (int i = 0; i < Math.Min(20, lines.Length); i++)
        {
            string text = lines[i].TrimStart();
            if (text.Length == 0 || text[0] is not ('/' or '*' or '#') && !text.StartsWith("<!--", StringComparison.Ordinal)) continue;
            bool Has(string word) => text.Contains(word, StringComparison.OrdinalIgnoreCase);
            if (generated == 0 && (Has("@generated") || Has("<auto-generated") ||
                Has("do not edit") && (Has("code generated") || Has("automatically generated")))) generated = i + 1;
            copyright |= Has("copyright");
            if (url == 0 && (text.Contains("https://") || text.Contains("http://"))) url = i + 1;
        }
        if (generated == 0 && !(copyright && url > 0)) return;
        string hash = Convert.ToHexStringLower(SHA256.HashData(bytes));
        if (generated > 0) output.Add(new(file.Relative, "generated", "generated_header", file.Relative, hash,
            "Generated marker; find generator/original before deferring", generated, "first_8192_bytes", UnresolvedSources: 1));
        if (copyright && url > 0) output.Add(new(file.Relative, "dependency", "distribution_header", file.Relative, hash,
            "Ownership/header candidate, confirm package versus authored code: " + FirstScalars(lines[url - 1].Trim(), 180),
            url, "first_8192_bytes"));
    }
}
