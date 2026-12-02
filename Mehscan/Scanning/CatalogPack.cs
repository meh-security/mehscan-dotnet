using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AstGrep;

namespace Mehscan;

internal sealed class CatalogPack
{
    internal const string EnvironmentVariable = "MEHSCAN_CATALOG";
    private static readonly CatalogPack Bundled = new(() =>
        typeof(CatalogPack).Assembly.GetManifestResourceStream("rule-catalog.zip")
        ?? throw new InvalidDataException("Missing embedded rule catalog"));
    private static readonly Lazy<CatalogPack> Selected = new(() =>
        Environment.GetEnvironmentVariable(EnvironmentVariable) is { Length: > 0 } path ? FromFile(path) : Bundled);
    internal static CatalogPack Current => Selected.Value;

    private readonly Lazy<ZipArchive> archive;
    private readonly Lazy<JsonElement> manifest;

    private CatalogPack(Func<Stream> open, string? path = null)
    {
        SourcePath = path;
        archive = new(() =>
        {
            var stream = open();
            try { return new ZipArchive(stream, ZipArchiveMode.Read); }
            catch { stream.Dispose(); throw; }
        });
        manifest = new(ReadManifest);
    }

    internal static CatalogPack FromFile(string path)
    {
        path = Path.GetFullPath(path);
        byte[] snapshot = File.ReadAllBytes(path);
        return new(() => new MemoryStream(snapshot, writable: false), path);
    }

    private JsonElement ReadManifest()
    {
        var manifest = JsonElement.Parse(ReadEntry("manifest.json"));
        if (manifest.ValueKind != JsonValueKind.Object || !manifest.TryGetProperty("version", out var version) ||
            version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out int format) || format != 1)
            throw new InvalidDataException("Unsupported rule catalog version");
        if (!manifest.TryGetProperty("revision", out var revision) || revision.ValueKind != JsonValueKind.String ||
            !manifest.TryGetProperty("rules", out var rules) || rules.ValueKind != JsonValueKind.Array ||
            !manifest.TryGetProperty("sha256", out var hashes) || hashes.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Invalid rule catalog manifest");
        if (Checksum(Encoding.UTF8.GetBytes(hashes.GetRawText())) != revision.GetString())
            throw new InvalidDataException("Rule catalog revision does not match its section checksums");
        return manifest;
    }

    // v38 inventories produced before packs have no catalog revision. This is
    // the digest of the sections expanded from that exact legacy catalog.
    internal const string LegacyRevision = "90b811502729a3e85cc4ff0cc21eda91a016204e2e9fff2a1f01640fc10efa4c";
    internal string? SourcePath { get; }
    internal int FormatVersion => manifest.Value.GetProperty("version").GetInt32();
    internal string Revision => manifest.Value.GetProperty("revision").GetString()!;
    internal JsonElement Members => manifest.Value.GetProperty("rules");
    internal int SectionCount => manifest.Value.GetProperty("sha256").GetPropertyCount();

    internal string RelationSource(string id) => manifest.Value.TryGetProperty("relation_sources", out var sources)
        ? "rules/" + RequiredString(sources, id, "relationship source")
        : "rules/relations/security-paths.yml";

    internal JsonElement Read(string path)
    {
        if (!manifest.Value.GetProperty("sha256").TryGetProperty(path, out var expected) || expected.ValueKind != JsonValueKind.String)
            throw new InvalidDataException($"Missing catalog checksum: {path}");
        byte[] bytes = ReadEntry(path);
        if (Checksum(bytes) != expected.GetString())
            throw new InvalidDataException($"Rule catalog checksum mismatch: {path}");
        return JsonElement.Parse(bytes);
    }

    internal void Verify()
    {
        var shards = new Dictionary<string, List<JsonElement>>(StringComparer.Ordinal);
        var rules = new HashSet<string>(StringComparer.Ordinal);
        foreach (var member in Members.EnumerateArray())
        {
            if (member.ValueKind != JsonValueKind.Object || !member.TryGetProperty("language", out var language) ||
                language.ValueKind != JsonValueKind.String || !Enum.TryParse<Language>(language.GetString(), true, out var syntax) ||
                !string.Equals(Enum.GetName(syntax)?.ToLowerInvariant(), language.GetString(), StringComparison.Ordinal))
                throw new InvalidDataException("Invalid catalog rule language");
            string id = RequiredString(member, "id", "rule");
            RequiredString(member, "source", "rule");
            if (!rules.Add(id)) throw new InvalidDataException($"Duplicate catalog rule ID: {id}");
            string shard = "rules/" + language.GetString() + ".json";
            if (!shards.TryGetValue(shard, out var members)) shards.Add(shard, members = []);
            members.Add(member);
        }
        HashSet<string> sections = new(["guidance.json", "questions.json", "relations.json"], StringComparer.Ordinal);
        sections.UnionWith(shards.Keys);
        var hashes = manifest.Value.GetProperty("sha256");
        if (SectionCount != sections.Count || !sections.SetEquals(hashes.EnumerateObject().Select(section => section.Name)))
            throw new InvalidDataException("Rule catalog checksum index does not match its declared sections");
        var zip = archive.Value;
        lock (zip)
        {
            sections.Add("manifest.json");
            if (zip.Entries.Count != sections.Count || !sections.SetEquals(zip.Entries.Select(entry => entry.FullName)))
                throw new InvalidDataException("Rule catalog ZIP entries do not match its checksum index");
            sections.Remove("manifest.json");
        }
        foreach (string section in sections.Order(StringComparer.Ordinal))
        {
            var contents = Read(section);
            var expected = section is "guidance.json" or "questions.json" ? JsonValueKind.Object : JsonValueKind.Array;
            if (contents.ValueKind != expected) throw new InvalidDataException($"Invalid catalog section: {section}");
            if (shards.TryGetValue(section, out var members)) VerifyShard(section, contents, members);
            if (section == "guidance.json" &&
                (contents.GetPropertyCount() != rules.Count || !rules.SetEquals(contents.EnumerateObject().Select(guide => guide.Name))))
                throw new InvalidDataException("Rule catalog guidance does not match its rules");
            if (section == "relations.json") VerifyRelationSources(contents, rules);
        }
    }

    private static void VerifyShard(string section, JsonElement contents, List<JsonElement> members)
    {
        if (contents.GetArrayLength() != members.Count)
            throw new InvalidDataException($"Rule catalog membership does not match {section}");
        for (int i = 0; i < members.Count; ++i)
        {
            var member = members[i];
            var rule = contents[i];
            string id = RequiredString(member, "id", "rule");
            if (id != RequiredString(rule, "id", "rule"))
                throw new InvalidDataException($"Rule catalog membership does not match {section}");
            if (RequiredString(member, "language", "rule") != RequiredString(rule, "language", "rule") ||
                RequiredString(member, "capability", "rule") != RequiredString(rule, "capability", "rule") ||
                !SameCwes(member, rule))
                throw new InvalidDataException($"Rule catalog metadata does not match {section}: {id}");
        }

        static bool SameCwes(JsonElement member, JsonElement rule)
        {
            bool hasExpected = member.TryGetProperty("cwe", out var expected) && expected.ValueKind != JsonValueKind.Null;
            bool hasActual = rule.TryGetProperty("cwe", out var actual) && actual.ValueKind != JsonValueKind.Null;
            return hasExpected == hasActual && (!hasExpected ||
                expected.ValueKind == JsonValueKind.Array && expected.EnumerateArray().All(cwe => cwe.ValueKind == JsonValueKind.String) &&
                JsonElement.DeepEquals(expected, actual));
        }
    }

    private void VerifyRelationSources(JsonElement contents, HashSet<string> rules)
    {
        var relationIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var relation in contents.EnumerateArray())
        {
            string id = RequiredString(relation, "id", "relationship");
            if (rules.Contains(id) || !relationIds.Add(id)) throw new InvalidDataException($"Duplicate catalog ID: {id}");
        }
        if (!manifest.Value.TryGetProperty("relation_sources", out var sources)) return;
        if (sources.ValueKind != JsonValueKind.Object || sources.GetPropertyCount() != relationIds.Count ||
            !relationIds.SetEquals(sources.EnumerateObject().Select(source => source.Name)))
            throw new InvalidDataException("Rule catalog relationship sources do not match its relationships");
        foreach (string id in relationIds) RequiredString(sources, id, "relationship source");
    }

    private static string RequiredString(JsonElement row, string key, string field) =>
        row.ValueKind == JsonValueKind.Object && row.TryGetProperty(key, out var value) &&
        value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 } text
            ? text : throw new InvalidDataException($"Invalid catalog {field} {key}");

    private byte[] ReadEntry(string path)
    {
        var zip = archive.Value;
        // Entry streams seek within the same archive. Hashing and JSON parsing can run independently.
        lock (zip)
        {
            var entry = zip.GetEntry(path) ?? throw new InvalidDataException($"Missing catalog entry {path}");
            if (entry.Length < 0 || entry.Length > Array.MaxLength)
                throw new InvalidDataException($"Invalid catalog entry length: {path}");
            byte[] bytes = GC.AllocateUninitializedArray<byte>((int)entry.Length);
            using var stream = entry.Open();
            stream.ReadExactly(bytes);
            if (stream.ReadByte() != -1)
                throw new InvalidDataException($"Invalid catalog entry length: {path}");
            return bytes;
        }
    }

    private static string Checksum(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
}
