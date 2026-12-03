using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Unicode;
using System.Text.Json.Nodes;

namespace Mehscan.Reporting;

internal static partial class ClosedReport
{
    internal static void ApplyPresentation(JsonObject report, string? category, string? runId,
        string? scopeLabel, string? project, string? revision)
    {
        report["verification_complete"] = Completion(report, IndependentSourceChecks(report)).VerificationComplete;
        var scan = report["scan"]!.AsObject();
        if (scan["sarif_automation"] is JsonObject recorded) ValidateAutomation(S(recorded, "category"), (string?)recorded["run_id"]);
        category ??= scan["impact_scope"] == null ? "mehscan/triaged" : "mehscan/triaged/changed";
        var automation = new JsonObject { ["category"] = category };
        if (runId != null) automation["run_id"] = runId;
        scan["sarif_automation"] = automation;
        foreach (var (label, prefix) in new[] { (scopeLabel, "Scope label: "), (project, "Project label: "), (revision, "Source revision label: ") })
            if (label != null)
            {
                var scope = (JsonArray)(scan["scope"] ??= new JsonArray());
                for (int i = scope.Count - 1; i >= 0; i--)
                    if (((string)scope[i]!).StartsWith(prefix, StringComparison.Ordinal)) scope.RemoveAt(i);
                scope.Add((JsonNode)(prefix + label));
            }
    }

    internal static (string Run, string Digest, ulong Generation) ReadCloseBinding(string path)
    {
        using var stream = File.OpenRead(path);
        using var doc = JsonDocument.Parse(stream, new JsonDocumentOptions { AllowDuplicateProperties = false });
        return ReadCloseBinding(doc.RootElement);
    }

    internal static (string Run, string Digest, ulong Generation) ReadCloseBinding(JsonElement receipt)
    {
        static JsonElement Field(JsonElement obj, string key, JsonValueKind kind) =>
            obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(key, out var v) && v.ValueKind == kind ? v :
            throw new InvalidDataException($"Invalid close receipt field {key}");
        static ulong Count(JsonElement obj, string key) => Field(obj, key, JsonValueKind.Number).TryGetUInt64(out ulong n) ? n :
            throw new InvalidDataException($"Invalid close receipt count {key}");
        Count(receipt, "sequence");
        var result = Field(receipt, "result", JsonValueKind.Object);
        var admitted = Field(receipt, "admitted_report", JsonValueKind.Object);
        string run = Field(receipt, "project_run", JsonValueKind.String).GetString()!;
        if (!Path.IsPathFullyQualified(run) || Field(result, "status", JsonValueKind.String).GetString() is not ("finished" or "cancelled" or "incomplete") ||
            Count(result, "generation") != Count(admitted, "generation"))
            throw new InvalidDataException("Invalid attempt or generation in close receipt");
        if (receipt.TryGetProperty("memory", out var memory) && memory.ValueKind != JsonValueKind.Null)
        {
            Field(memory, "status", JsonValueKind.String);
            foreach (string key in new[] { "batch", "snapshot" })
                if (memory.TryGetProperty(key, out var v) && v.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
                    throw new InvalidDataException($"Invalid close receipt memory field {key}");
        }
        string digest = Field(admitted, "findings_sha256", JsonValueKind.String).GetString()!;
        return (run, digest, Count(admitted, "generation"));
    }

    internal static string CheckAdmittedProject(ProjectReceipt project,
        (string Run, string Digest, ulong Generation) binding, string mismatchMessage)
    {
        if ((ulong?)project.Admitted?["generation"] != binding.Generation ||
            (string?)project.Admitted?["findings_sha256"] != binding.Digest)
            throw new InvalidDataException(mismatchMessage);

        string findings = FindingsPath(binding.Run);
        ProjectReceipt.Outside(project.SourceRoot, findings);
        return findings;
    }

    private static string FindingsPath(string run) => Path.Combine(Path.GetDirectoryName(run) ?? run, "findings.json");

    internal static byte[] ReadVerifiedFindings(string path, string digest)
    {
        byte[] bytes = File.ReadAllBytes(path);
        if (!string.Equals(Convert.ToHexStringLower(SHA256.HashData(bytes)), digest, StringComparison.Ordinal))
            throw new InvalidDataException("Findings differ from the admitted report");
        return bytes;
    }

    internal static JsonObject ReadReceipt((string Run, string Digest, ulong Generation) binding, bool retainDecisions)
    {
        byte[] bytes = ReadVerifiedFindings(FindingsPath(binding.Run), binding.Digest);
        if (!Utf8.IsValid(bytes)) throw new InvalidDataException("Findings must be UTF-8 JSON");
        using var findings = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 128 });
        try { return FindingContract.Read(findings.RootElement, retainDecisions); }
        catch (InvalidOperationException e) { throw new InvalidDataException("Invalid finding report value", e); }
    }

    internal static void ValidateAutomation(string category, string? id)
    {
        static bool Segment(string s) => s.Length > 0 && s is not ("." or "..") &&
            s.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');
        if (category.Length > 256 || !category.Split('/').All(Segment)) throw new ArgumentException("Invalid SARIF category");
        if (id != null && (id.Length > 128 || !Segment(id))) throw new ArgumentException("Invalid SARIF run ID");
    }

    private static string S(JsonNode node, string key) => (string)node[key]!;
    private static ulong N(JsonNode node, string key) =>
        node[key] is JsonValue value && value.TryGetValue<int>(out int count) ? checked((ulong)count) : (ulong)node[key]!;
    private static IEnumerable<JsonNode> Items(JsonNode node, string key) =>
        node[key] is JsonArray a ? a.Select(x => x!) : [];
    private static IEnumerable<string> Strings(JsonNode node, string key) => Items(node, key).Select(x => x.GetValue<string>());

    private static bool ModelCheckPending(JsonNode check) => S(check, "status") is "deferred" or "unstarted";

    private static (string Id, string Question) CheckIdentity(JsonNode check) => (S(check, "id"), S(check, "question"));

    private static IEnumerable<JsonNode> IndependentSourceChecks(JsonNode report)
    {
        var modeled = report["modeled_review"] is {} model ?
            Items(model, "checks").Select(CheckIdentity).ToHashSet() : null;
        return Items(report, "source_review_cases").Where(c => S(c, "status") != "excluded")
            .SelectMany(c => Items(c, "checks")).Where(c => modeled?.Contains(CheckIdentity(c)) != true);
    }

    private static bool SourceCheckPending(JsonNode check) => S(check, "status") is "unresolved" or "not_checked";

    private static (bool WorkComplete, bool VerificationComplete) Completion(JsonNode report, IEnumerable<JsonNode> namedChecks)
    {
        var work = report["triage"]!["work"]!;
        var model = report["modeled_review"];
        bool accounted = (bool)work["complete"]! && N(work, "completed_review_count") == N(work, "scheduled_review_count") &&
            N(work, "completed_bundle_count") == N(work, "scheduled_bundle_count") &&
            !Items(work, "missing_review_ids").Any() && !Items(work, "invalid_review_ids").Any() && !Items(work, "deferred_review_ids").Any() &&
            !namedChecks.Any(SourceCheckPending) &&
            (model == null || S(model, "state") == "finished" && !Items(model, "checks").Any(ModelCheckPending));
        return (accounted, accounted && N(report["summary"]!, "needs_review_decisions") == 0);
    }

    private static IEnumerable<JsonNode> Flows(JsonNode finding)
    {
        if (finding["flow"] is {} flow) yield return flow;
        foreach (var other in Items(finding, "additional_flows")) yield return other;
    }
}
