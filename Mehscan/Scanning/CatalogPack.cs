using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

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

    private CatalogPack(Func<Stream> open)
    {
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
        byte[] snapshot = File.ReadAllBytes(path);
        return new(() => new MemoryStream(snapshot, writable: false));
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
    internal string Revision => manifest.Value.GetProperty("revision").GetString()!;
    internal JsonElement Members => manifest.Value.GetProperty("rules");

    internal string RelationSource(string id) => manifest.Value.TryGetProperty("relation_sources", out var sources)
        ? "rules/" + sources.GetProperty(id).GetString()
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
