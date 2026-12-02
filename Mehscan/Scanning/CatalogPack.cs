using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;

namespace Mehscan;

internal sealed class CatalogPack
{
    internal static readonly CatalogPack Bundled = new(() =>
        typeof(CatalogPack).Assembly.GetManifestResourceStream("rule-catalog.zip")
        ?? throw new InvalidDataException("Missing embedded rule catalog"));

    private readonly Func<Stream> open;
    private readonly Lazy<JsonElement> manifest;

    internal CatalogPack(Func<Stream> open)
    {
        this.open = open;
        manifest = new(ReadManifest);
    }

    private JsonElement ReadManifest()
    {
        var manifest = Parse("manifest.json", expectedHash: null);
        if (manifest.GetProperty("version").GetInt32() != 1)
            throw new InvalidDataException("Unsupported rule catalog version");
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

    internal JsonElement Read(string path) =>
        Parse(path, manifest.Value.GetProperty("sha256").GetProperty(path).GetString());

    private JsonElement Parse(string path, string? expectedHash)
    {
        using var resource = open();
        using var archive = new ZipArchive(resource);
        using var stream = (archive.GetEntry(path) ?? throw new InvalidDataException($"Missing catalog entry {path}")).Open();
        using var bytes = new MemoryStream();
        stream.CopyTo(bytes);
        var json = bytes.GetBuffer().AsMemory(0, checked((int)bytes.Length));
        if (expectedHash != null && Convert.ToHexStringLower(SHA256.HashData(json.Span)) != expectedHash)
            throw new InvalidDataException($"Rule catalog checksum mismatch: {path}");
        using var document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }
}
