using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan.Reporting;

internal sealed record ProjectReceipt(string SourceRoot, string Inventory, string Fingerprint, string Run, JsonObject? Admitted)
{
    public static JsonObject Resolve(string path)
    {
        path = ChangedPaths.Resolve(Path.GetFullPath(path));
        using var file = File.OpenRead(path);
        using var doc = JsonDocument.Parse(file, new JsonDocumentOptions { AllowDuplicateProperties = false });
        var json = JsonObject.Create(doc.RootElement.Clone()) ?? throw new InvalidDataException("Invalid project receipt");
        string Field(string key) => json[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : throw new InvalidDataException($"Invalid project receipt field {key}");
        if (json["schema_version"] is not JsonValue version || !version.TryGetValue<uint>(out var number) || number != 1)
            throw new InvalidDataException("Unsupported project receipt version");
        string source = Field("source_root"), inventory = Field("inventory"), fingerprint = Field("inventory_fingerprint"), key = Field("repository_key"), stream = Field("stream");
        if (!Path.IsPathFullyQualified(source) || !Directory.Exists(source)) throw new InvalidDataException("Project receipt requires an existing source root");
        ValidateLabel(stream, "review stream");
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
        if (json["report_manifest_sha256"] is {} digestNode)
        {
            if (digestNode is not JsonValue dv || !dv.TryGetValue<string>(out _)) throw new InvalidDataException("Invalid report manifest digest");
        }
        else if (Path.GetDirectoryName(path) != ChangedPaths.Resolve(inventory)) throw new InvalidDataException("Project receipt must accompany its prepared inventory");
        if (json["admitted_report"] != null && json["admitted_report"] is not JsonObject) throw new InvalidDataException("Invalid admitted report descriptor");
        var admitted = json["admitted_report"]?.AsObject();
        if (admitted != null && (admitted["generation"] is not JsonValue g || !g.TryGetValue<ulong>(out _) ||
            admitted["findings_sha256"] is not JsonValue digest || !digest.TryGetValue<string>(out _))) throw new InvalidDataException("Invalid admitted report descriptor");
        var result = new JsonObject { ["schema_version"] = 1, ["source_root"] = source, ["inventory"] = inventory, ["inventory_fingerprint"] = fingerprint,
            ["repository_key"] = key, ["state_store"] = Field("state_store"), ["memory_store"] = Field("memory_store"), ["stream"] = stream,
            ["memory"] = new JsonObject { ["reason"] = memory["reason"]?.DeepClone() } };
        if (json["report_manifest_sha256"] != null) result["report_manifest_sha256"] = json["report_manifest_sha256"]!.DeepClone();
        if (json["deployment"] != null)
        {
            string deployment = Field("deployment");
            ValidateLabel(deployment, "deployment");
            result["deployment"] = deployment;
        }
        if (json["routed_source_generation"] != null) result["routed_source_generation"] = json["routed_source_generation"]!.DeepClone();
        if (admitted != null) result["admitted_report"] = new JsonObject { ["generation"] = admitted["generation"]!.DeepClone(), ["findings_sha256"] = admitted["findings_sha256"]!.DeepClone() };
        return result;
    }

    public static ProjectReceipt Open(string path)
    {
        var receipt = Resolve(path);
        return Open(path, receipt);
    }

    internal static ProjectReceipt Open(string path, JsonObject receipt)
    {
        string source = (string)receipt["source_root"]!;
        string run = Path.Combine(Path.GetDirectoryName(ChangedPaths.Resolve(Path.GetFullPath(path)))!, "run");
        Outside(source, run);
        string expected = (string?)receipt["report_manifest_sha256"] ?? throw new InvalidDataException("Report requires an admitted project run");
        using var manifest = File.OpenRead(Path.Combine(run, "manifest.json"));
        if (Convert.ToHexStringLower(SHA256.HashData(manifest)) != expected) throw new InvalidDataException("Report manifest differs from the admitted project run");
        return new(source, (string)receipt["inventory"]!, (string)receipt["inventory_fingerprint"]!, run, receipt["admitted_report"]?.AsObject());
    }

    internal static void ValidateLabel(string label, string field)
    {
        if (label.Length == 0 || label.Trim() != label || Encoding.UTF8.GetByteCount(label) > 512 || label.Any(char.IsControl))
            throw new InvalidDataException($"Invalid project {field}");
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
