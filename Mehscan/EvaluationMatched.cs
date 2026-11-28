using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using YamlDotNet.RepresentationModel;

namespace Mehscan;

internal static partial class Evaluation
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly string[] Instructions = [
        "Report a finding only when the supplied source or context supports a concrete security concern; scanner evidence and candidates are review leads, not verdicts.",
        "For controls whose effective behavior may be owned or changed by a framework, reverse proxy, API gateway, service mesh, platform, or client, absence in application source is not proof that the deployed control is absent.",
        "Use confirmed only when the supplied evidence establishes the weakness. Use needs_verification with verify_effective_control when deployment evidence is required; identify the likely control layer and the exact artifact or runtime behavior to inspect.",
        "For HTTP response policy, inspect the final externally visible response on the affected route and environment, including duplicate, overwritten, or stripped headers, plus relevant proxy, gateway, CDN, ingress, and framework configuration.",
        "Recommend fix_application only when application code owns the defective behavior. Recommend fix_control_layer only when the authoritative external layer is established. Do not recommend duplicate controls without a stated defense-in-depth reason.",
        "If the concern is disproved, emit no finding rather than a confirmed or needs_verification finding.",
    ];

    private static string Normalize(string path)
    {
        path = path.Replace('\\', '/');
        int start = 0;
        while (path.AsSpan(start).StartsWith("./", StringComparison.Ordinal)) start += 2;
        return path[start..];
    }

    private static string? SourceLanguage(string file) => Path.GetExtension(file).ToLowerInvariant() switch {
        ".c" => "c", ".cc" or ".cpp" or ".cxx" or ".c++" or ".h" or ".hh" or ".hpp" or ".hxx" => "cpp", ".cs" => "csharp",
        ".java" => "java", ".tsx" => "tsx", ".ts" => "typescript", ".js" => "javascript", ".py" => "python", ".go" => "go",
        ".rb" or ".rbw" or ".gemspec" or ".rake" or ".ru" => "ruby", _ when Path.GetFileName(file).ToLowerInvariant() is "gemfile" or "rakefile" => "ruby", _ => null };

    private sealed record Inputs(JsonObject[] Evidence, JsonObject[] Candidates)
    {
        internal static Inputs Scan(string dir)
        {
            var scan = ScanReport.Read(new Repository(dir), false, Math.Min(32, Environment.ProcessorCount), null);
            static JsonObject Canonical(JsonObject item, string type) =>
                FindingContract.ReadInventory(JsonSerializer.SerializeToElement(item, OutputContext.Default.JsonObject), type);
            return new(Rows(scan["evidence"]).Select(x => Canonical(x, "Evidence")).ToArray(),
                Rows(ScanCandidates.Build(scan)["candidates"]).Select(x => Canonical(x, "Candidate")).ToArray());
        }
    }

    private static JsonObject Matched(string root, YamlNode manifest, JsonElement? responses)
    {
        string suite = manifest.Text("id"), objective = Nonempty(manifest, "objective");
        string[] modes = manifest.Strings("modes");
        Require(modes.Length == Modes.Length && modes.ToHashSet().SetEquals(Modes), "Expected each matched mode exactly once");
        var cases = ReadCases(manifest);
        var trials = new JsonArray();
        var scans = new Dictionary<string, Inputs>(StringComparer.Ordinal);
        var contract = new JsonObject { ["version"] = "1.0", ["instructions"] = Words(Instructions) };
        foreach (var c in cases)
        {
            string dir = BenchmarkManifest.Resolve(root, c.Root), file = BenchmarkManifest.Resolve(dir, c.File);
            Require(SourceLanguage(file) == c.Language, $"Source extension does not match language for {c.Id}");
            using var stream = File.OpenRead(file);
            Require(stream.Length <= 256 * 1024, $"Evaluation source exceeds the 256 KiB limit for {c.Id}");
            var bytes = new byte[stream.Length];
            stream.ReadExactly(bytes);
            Require(stream.ReadByte() == -1, $"Evaluation source changed during read for {c.Id}");
            string text = StrictUtf8.GetString(bytes);
            ulong lines = (ulong)Math.Max(1, text.Count('\n') + (text.EndsWith('\n') ? 0 : 1));
            Require(c.Expected.Concat(c.Ignored).Concat(c.Safe).All(r => r.Start > 0 && r.Start <= r.End && r.End <= lines) &&
                !c.Expected.Any(r => c.Safe.Concat(c.Ignored).Any(r.Overlaps)), $"Invalid or overlapping source ranges for {c.Id}");
            if (!scans.TryGetValue(dir, out var scan)) scans.Add(dir, scan = Inputs.Scan(dir));
            string path = Normalize(c.File);
            var evidence = scan.Evidence.Where(e => (string?)e["location"]!["path"] == path).Select(e => e.DeepClone().AsObject()).ToArray();
            var candidates = scan.Candidates.Where(e => (string?)e["primary_location"]!["path"] == path || (string?)e["source"]!["location"]!["path"] == path)
                .Select(e => e.DeepClone().AsObject()).ToArray();
            if (evidence.Any(e => (string?)e["kind"] == "secret")) text = Redact(bytes, evidence, candidates);
            foreach (string mode in modes)
            {
                var trial = new JsonObject { ["id"] = c.Id + "::" + mode, ["case_id"] = c.Id, ["mode"] = mode, ["objective"] = objective, ["review_contract"] = contract.DeepClone(),
                    ["source"] = new JsonObject { ["path"] = path, ["language"] = c.Language, ["text"] = text } };
                void Attach(string key, IEnumerable<JsonObject> items)
                {
                    var nodes = items.Select(x => x.DeepClone()).ToArray();
                    if (nodes.Length > 0) trial[key] = new JsonArray(nodes);
                }
                if (mode == "evidence_assisted") Attach("evidence", evidence);
                if (mode == "candidate_assisted")
                {
                    Attach("candidates", candidates);
                    Attach("configuration_reviews", evidence.Where(x => (string?)x["kind"] == "security_configuration"));
                }
                trials.Add((JsonNode)trial);
            }
        }
        string packId = EvidenceId.Hash("evalpack-", suite + "\0" + "1.1\0" + EvaluationYaml.Encode(trials));
        var pack = new JsonObject { ["schema_version"] = "1.1", ["suite_id"] = suite, ["pack_id"] = packId,
            ["scan_schema_version"] = "2.1", ["trial_count"] = trials.Count, ["trials"] = trials };
        return responses is {} response ? ScoreMatched(pack, cases.ToDictionary(c => c.Id), response) : pack;
    }

    private static string Redact(byte[] bytes, JsonObject[] evidence, JsonObject[] candidates)
    {
        static (int Start, int End) Range(JsonNode loc) => (checked((int)(ulong)loc["start"]!["byte_offset"]!), checked((int)(ulong)loc["end"]!["byte_offset"]!));
        var ranges = evidence.Where(e => (string?)e["kind"] == "secret").Select(e => Range(e["location"]!)).ToArray();
        foreach (var (start, end) in ranges)
            if (start < end && end <= bytes.Length) bytes.AsSpan(start, end - start).Fill((byte)'*');
        bool Overlaps(JsonNode loc)
        {
            var (start, end) = Range(loc);
            return ranges.Any(r => start < r.End && r.Start < end);
        }
        foreach (var e in evidence)
        {
            if (e["captures"] is not JsonObject captures) continue;
            foreach (var (name, capture) in captures)
            {
                if (!Overlaps(capture!["location"]!)) continue;
                capture["text"] = "[REDACTED]";
                if (e["context"]?["literals"] is JsonObject literals && literals.Remove(name) && literals.Count == 0)
                    e["context"]!.AsObject().Remove("literals");
            }
        }
        foreach (var c in candidates)
            foreach (var e in Rows(c["protections"]).Prepend(c["source"]!.AsObject()).Prepend(c["sink"]!.AsObject()))
                if (Overlaps(e["location"]!)) e["context"]?.AsObject().Remove("literals");
        return StrictUtf8.GetString(bytes);
    }
}
