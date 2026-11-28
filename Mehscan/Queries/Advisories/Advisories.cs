using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Tomlyn;
using Tomlyn.Model;
using Tomlyn.Serialization;

namespace Mehscan;

internal sealed record AdvisoryFinding(string AdvisoryId, string Title, string Package, string Version, string Source,
    string Kind, [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? Informational, string[] Aliases,
    string[] Categories, string[] Patched, string[] Unaffected, string[] AffectedArch, string[] AffectedOs,
    SortedDictionary<string, string[]> AffectedFunctions, string AdvisoryPath, string Assessment);

internal sealed record AdvisoryReport(int SchemaVersion, string LockfileSha256, SortedDictionary<string, string> DatabaseFilesSha256,
    int RegistryPackagesChecked, List<string> ExcludedPackages, AdvisoryFinding[] Findings, List<string> Diagnostics,
    bool VersionMatchingComplete);

[TomlSerializable(typeof(TomlTable))]
internal partial class AdvisoryTomlContext : TomlSerializerContext;

internal static class Advisories
{
    private static TomlTable Parse(string text)
    {
        try { return TomlSerializer.Deserialize(text, AdvisoryTomlContext.Default.TomlTable) ?? throw new InvalidDataException("expected TOML document"); }
        catch (TomlException e) { throw new InvalidDataException(e.Message, e); }
    }

    private static string Hash(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    private static object? Value(TomlTable? table, string key) => table != null && table.TryGetValue(key, out var value) ? value : null;
    private static string[] Strings(object? value) => value switch
    {
        null => [],
        TomlArray array => array.Select(v => v as string ?? throw new InvalidDataException("expected string array member")).ToArray(),
        _ => throw new InvalidDataException("expected string array")
    };

    public static AdvisoryReport Inspect(string root, string database, bool includeInformational)
    {
        string crates = Path.Combine(database, "crates");
        if (!Directory.Exists(crates)) throw new InvalidDataException("database must contain a crates directory");
        byte[] bytes = File.ReadAllBytes(Path.Combine(root, "Cargo.lock"));
        var doc = Parse(ChangedSnapshot.Utf8.GetString(bytes));
        if (Value(doc, "package") is not TomlTableArray packages) throw new InvalidDataException("Cargo.lock has no package records");
        var seen = new HashSet<(string, string, string)>();
        var hashes = new SortedDictionary<string, string>(ChangedSnapshot.PathOrder);
        List<string> excluded = [], diagnostics = [];
        List<AdvisoryFinding> findings = [];
        int checkedCount = 0;
        foreach (var package in packages)
        {
            string name = Value(package, "name") as string ?? throw new InvalidDataException("package name missing");
            if (name.Length == 0 || !name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
                throw new InvalidDataException("invalid crate name in lockfile");
            string version = Value(package, "version") as string ?? throw new InvalidDataException($"version missing for {name}");
            string source = Value(package, "source") as string ?? "";
            if (source is not ("registry+https://github.com/rust-lang/crates.io-index" or "sparse+https://index.crates.io/"))
            {
                excluded.Add($"{name}@{version}: local, git or unsupported registry source");
                continue;
            }
            if (!seen.Add((name, version, source))) continue;
            CargoVersion parsed;
            try { parsed = CargoVersion.Parse(version); }
            catch (FormatException e) { throw new InvalidDataException($"{name}: {e.Message}", e); }
            if (parsed.Prerelease)
            {
                diagnostics.Add($"{name}@{version}: prerelease version requires separate assessment");
                continue;
            }
            checkedCount++;
            string[] entries;
            try { entries = Directory.GetFileSystemEntries(Path.Combine(crates, name)); }
            catch (DirectoryNotFoundException) when (!File.Exists(Path.Combine(crates, name))) { continue; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { diagnostics.Add($"{name}: {e.Message}"); continue; }
            var ids = new HashSet<string>(StringComparer.Ordinal);
            foreach (var entry in entries.Where(p => Path.GetExtension(p) == ".md").Order(ChangedSnapshot.PathOrder))
            {
                string path = $"crates/{name}/{Path.GetFileName(entry)}";
                try
                {
                    using var stream = File.OpenRead(entry);
                    if (stream.Length > 1024 * 1024) throw new InvalidDataException("advisory exceeds 1 MiB");
                    var data = new byte[(int)stream.Length];
                    stream.ReadExactly(data);
                    if (stream.ReadByte() >= 0) throw new InvalidDataException("advisory changed while reading");
                    hashes[path] = Hash(data);
                    var finding = Match(ChangedSnapshot.Utf8.GetString(data), name, version, parsed, source, path, ids, includeInformational);
                    if (finding != null) findings.Add(finding);
                }
                catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or DecoderFallbackException)
                { diagnostics.Add($"{path}: {e.Message}"); }
            }
        }
        var order = StringComparer.Ordinal;
        return new(1, Hash(bytes), hashes, checkedCount, excluded, findings.OrderBy(f => f.Package, order)
            .ThenBy(f => f.Version, order).ThenBy(f => f.AdvisoryId, ChangedSnapshot.PathOrder).ToArray(), diagnostics, diagnostics.Count == 0);
    }

    private static AdvisoryFinding? Match(string text, string name, string version, CargoVersion parsed, string source,
        string path, HashSet<string> ids, bool includeInformational)
    {
        const string fence = "```toml";
        int start = text.IndexOf(fence, StringComparison.Ordinal);
        if (start < 0) throw new InvalidDataException("missing TOML fence");
        start += fence.Length;
        int end = text.IndexOf("```", start, StringComparison.Ordinal);
        if (end < 0) throw new InvalidDataException("unterminated TOML fence");
        var doc = Parse(text[start..end]);
        var advisory = Value(doc, "advisory") as TomlTable;
        string id = Value(advisory, "id") as string ?? throw new InvalidDataException("missing advisory.id");
        string package = Value(advisory, "package") as string ?? throw new InvalidDataException("missing advisory.package");
        if (!id.StartsWith("RUSTSEC-", StringComparison.Ordinal) || package != name) throw new InvalidDataException("advisory ID/package identity mismatch");
        if (!ids.Add(id)) throw new InvalidDataException($"duplicate advisory ID {id}");
        if (advisory!.ContainsKey("withdrawn")) return null;
        var info = Value(advisory, "informational");
        if (info != null && info is not string) throw new InvalidDataException("informational kind must be a string");
        string[] categories = Strings(Value(advisory, "categories"));
        string kind = categories.Contains("malicious") ? "malicious" : info as string ?? "vulnerability";
        if (info != null && !includeInformational && kind != "malicious") return null;
        if (Value(doc, "versions") is not TomlTable { Kind: ObjectKind.Table } versions)
            throw new InvalidDataException("versions table missing");
        var patched = Strings(Value(versions, "patched"));
        var unaffected = Strings(Value(versions, "unaffected"));
        bool covered = false;
        foreach (var range in patched.Concat(unaffected))
        {
            try { covered |= parsed.Matches(range); }
            catch (FormatException e) { throw new InvalidDataException($"invalid version range \"{range}\": {e.Message}", e); }
        }
        if (covered) return null;
        var affected = Value(doc, "affected") as TomlTable;
        var functions = new SortedDictionary<string, string[]>(ChangedSnapshot.PathOrder);
        // v0.19.0 projects function ranges from a declared [affected.functions] table.
        if (Value(affected, "functions") is TomlTable { Kind: ObjectKind.Table } table)
            foreach (var (function, ranges) in table) functions.Add(function, Strings(ranges));
        string title = id;
        foreach (var line in text.AsSpan(end + 3).EnumerateLines())
            if (line.StartsWith("# ")) { title = line[2..].Trim().ToString(); break; }
        return new(id, title, name, version, source, kind, info as string, Strings(Value(advisory, "aliases")),
            categories, patched, unaffected, Strings(Value(affected, "arch")), Strings(Value(affected, "os")), functions,
            path, "version_match_requires_applicability_review");
    }
}
