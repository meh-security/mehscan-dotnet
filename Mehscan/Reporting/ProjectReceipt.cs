using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan.Reporting;

internal sealed record ProjectReceipt(string SourceRoot, string Inventory, string Fingerprint, string Run, JsonObject? Admitted)
{
    public static ProjectReceipt Open(string path)
    {
        path = ChangedPaths.Resolve(Path.GetFullPath(path));
        using var file = File.OpenRead(path);
        using var doc = JsonDocument.Parse(file, new JsonDocumentOptions { AllowDuplicateProperties = false });
        var json = JsonObject.Create(doc.RootElement.Clone()) ?? throw new InvalidDataException("Invalid project receipt");
        string Field(string key) => json[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : throw new InvalidDataException($"Invalid project receipt field {key}");
        if ((uint?)json["schema_version"] != 1) throw new InvalidDataException("Unsupported project receipt version");
        string source = Field("source_root"), inventory = Field("inventory"), fingerprint = Field("inventory_fingerprint"), key = Field("repository_key"), stream = Field("stream");
        if (!Path.IsPathFullyQualified(source) || !Directory.Exists(source)) throw new InvalidDataException("Project receipt requires an existing source root");
        if (string.IsNullOrWhiteSpace(stream) || stream.Trim() != stream || Encoding.UTF8.GetByteCount(stream) > 512 || stream.Any(char.IsControl))
            throw new InvalidDataException("Invalid project review stream");
        if (json["memory"] is not JsonObject memory || memory["reason"] is {} why && !(why is JsonValue mv && mv.TryGetValue<string>(out _)))
            throw new InvalidDataException("Invalid project memory descriptor");
        if (json["routed_source_generation"] is {} routed && !(routed is JsonValue rv && rv.TryGetValue<ulong>(out _)))
            throw new InvalidDataException("Invalid routed source generation");
        Outside(source, path);
        foreach (string external in new[] { inventory, Field("state_store"), Field("memory_store") }) Outside(source, external);
        using var summaryFile = File.OpenRead(Path.Combine(inventory, "overview.json"));
        using var summaryDoc = JsonDocument.Parse(summaryFile);
        var summary = JsonObject.Create(summaryDoc.RootElement);
        if ((string?)summary?["input_fingerprint"] != fingerprint || (string?)summary?["native_identity"]?["repository"]?["repository_key"] != key)
            throw new InvalidDataException("Prepared project inventory differs from its receipt");
        string run = Path.Combine(Path.GetDirectoryName(path)!, "run");
        Outside(source, run);
        string expected = Field("report_manifest_sha256");
        using var manifest = File.OpenRead(Path.Combine(run, "manifest.json"));
        if (Convert.ToHexStringLower(SHA256.HashData(manifest)) != expected) throw new InvalidDataException("Report manifest differs from the admitted project run");
        var admitted = json["admitted_report"]?.AsObject();
        if (admitted != null && (admitted["generation"] is not JsonValue g || !g.TryGetValue<ulong>(out _) ||
            admitted["findings_sha256"] is not JsonValue digest || !digest.TryGetValue<string>(out _))) throw new InvalidDataException("Invalid admitted report descriptor");
        return new(source, inventory, fingerprint, run, admitted);
    }

    internal static void Outside(string source, string path)
    {
        if (!Path.IsPathFullyQualified(path)) throw new InvalidDataException("Project receipt requires absolute paths");
        var resolved = ChangedPaths.Resolve(path);
        var relative = Path.GetRelativePath(ChangedPaths.Resolve(source), resolved);
        if (!Path.IsPathRooted(relative) && relative != ".." && !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw new InvalidDataException("Project artifacts must stay outside the source root");
    }
}
