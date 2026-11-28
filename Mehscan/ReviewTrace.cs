using System.Text;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static void Line(string value, int max, string field)
    {
        string trimmed = value.Trim();
        Require(trimmed.Length > 0 && !trimmed.Any(char.IsControl) && trimmed.EnumerateRunes().Count() <= max,
            $"Invalid {field}: expected a nonempty line of at most {max} characters");
    }

    private static void ValidateVerdict(JsonObject result, string decision)
    {
        Line(Str(result["summary"])!, 500, "review summary");
        var checks = Words(result, "checks").ToArray();
        Require(checks.Length <= 5 && (decision == "needs_review") == (checks.Length > 0), "Checks do not match the verdict");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string check in checks)
        {
            Line(check, 300, "review check");
            Require(seen.Add(check.Trim()), "Duplicate review check");
        }
        if (result["diagnosis"] is not JsonObject diagnosis) return;
        Require(decision == "issue", "Only an issue may include a diagnosis");
        Line(Str(diagnosis["title"])!, 160, "diagnosis title");
        Line(Str(diagnosis["impact"])!, 1000, "diagnosis impact");
        Line(Str(diagnosis["remediation"])!, 1000, "diagnosis remediation");
        var cwes = Words(diagnosis, "cwes").ToArray();
        Require(cwes.Length <= 5 && cwes.Distinct().Count() == cwes.Length && cwes.All(s => s.StartsWith("CWE-", StringComparison.Ordinal) &&
            s.Length is >= 5 and <= 10 && s[4] != '0' && s.AsSpan(4).IndexOfAnyExceptInRange('0', '9') < 0), "Invalid diagnosis CWE list");
    }

    private static Dictionary<string, List<JsonNode>> SuppliedLocations(JsonNode review)
    {
        var available = new Dictionary<string, List<JsonNode>>(StringComparer.Ordinal);
        void Register(JsonNode row, string key)
        {
            if (Str(row[key]) is not {} id) return;
            if (!available.TryGetValue(id, out var locations)) available.Add(id, locations = []);
            locations.Add(row["location"]!);
        }
        if (review["candidate"] is {} candidate)
        {
            Register(candidate["source"]!, "id");
            Register(candidate["sink"]!, "id");
            foreach (var guard in Objects(candidate["protections"])) Register(guard, "id");
            foreach (var step in Objects(candidate["steps"])) Register(step, "evidence_id");
        }
        else foreach (var evidence in Objects(review["evidence"])) Register(evidence, "id");
        foreach (var fact in Objects(review["facts"])) Register(fact, "evidence_id");
        return available;
    }

    private static void ValidateTrace(JsonObject result, JsonNode review, string decision)
    {
        var trace = result["investigation"] ?? throw new InvalidDataException("Review requires an investigation trace");
        if (trace["journal_summary"] is {} journal)
        {
            string name = Str(journal["file"])!;
            Require(name.Trim().Length > 0 && !Path.IsPathFullyQualified(name) && !name.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Contains(".."),
                "Invalid journal filename");
            UInt128 unsuccessful = (UInt128)(ulong)journal["failed_count"]! + (ulong)journal["empty_count"]! + (ulong)journal["truncated_count"]!;
            Require(unsuccessful <= (ulong)journal["query_count"]!, "Invalid journal counts");
        }
        var available = SuppliedLocations(review);
        long size = 0;
        foreach (var artifact in Objects(trace["decisive_artifacts"]))
        {
            string key = Str(artifact["artifact_id"])!, excerpt = Str(artifact["excerpt"])!;
            Line(key, 120, "artifact ID");
            Require(excerpt.Trim().Length > 0 && !excerpt.Contains('\0') && excerpt.EnumerateRunes().Count() <= 4000 &&
                available.TryAdd(key, [artifact["location"]!]), "Duplicate artifact ID or invalid excerpt");
            size += Encoding.UTF8.GetByteCount(excerpt);
        }
        Require(size <= 256 * 1024, "Retrieved evidence exceeds the 256 KiB limit");
        var cited = new HashSet<string>(StringComparer.Ordinal);
        var citations = new HashSet<(string, string)>();
        foreach (var citation in Objects(trace["citations"]))
        {
            string id = Str(citation["artifact_id"])!, claim = Str(citation["claim"])!;
            Line(claim, 500, "citation claim");
            Require(available.ContainsKey(id) && citations.Add((id, claim.Trim())), "Unknown artifact or repeated citation");
            cited.Add(id);
        }
        Require(decision == "needs_review" || cited.Contains(Str(result["selected_anchor_id"])!), "A decisive verdict must cite its selected anchor");
        foreach (var inference in Objects(trace["reviewer_inferences"]))
        {
            Line(Str(inference["claim"])!, 500, "reviewer inference");
            var ids = Words(inference, "artifact_ids").ToArray();
            Require(ids.Length > 0 && ids.Distinct().Count() == ids.Length && ids.All(available.ContainsKey), "Invalid inference evidence");
        }
        var questions = Words(result, "checks").Concat(Words(review["investigation"]!, "missing_facts"))
            .Select(s => s.Trim().ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
        var leads = Objects(trace["reviewer_origin_leads"]).ToArray();
        Require(leads.Length <= 3, "Too many reviewer-origin leads");
        foreach (var lead in leads)
        {
            foreach (string field in new[] { "question", "security_relevance", "distinct_from_review" }) Line(Str(lead[field])!, 500, field);
            Require(questions.Add(Str(lead["question"])!.Trim().ToLowerInvariant()), "Reviewer-origin question repeats an existing question");
            var ids = Words(lead, "artifact_ids").ToArray();
            var loc = lead["location"]!;
            bool fragmented = Contiguous(loc, ids, available);
            Require(ids.Length > 0 && (ids.Length <= 4 || fragmented) && ids.Distinct().Count() == ids.Length && ids.All(cited.Contains),
                "Invalid reviewer-origin lead citations");
            var start = Num(loc["start"]!["byte_offset"])!.Value;
            var end = Num(loc["end"]!["byte_offset"])!.Value;
            Require(fragmented || start <= end && ids.SelectMany(id => available[id]).Any(span =>
                Str(span["path"]) == Str(loc["path"]) && Num(span["start"]!["byte_offset"]) <= start && Num(span["end"]!["byte_offset"]) >= end),
                "Reviewer-origin lead lies outside its cited source");
        }
        var blockers = new HashSet<string>(StringComparer.Ordinal);
        foreach (string blocker in Words(trace, "blockers"))
        {
            Line(blocker, 700, "investigation blocker");
            Require(blockers.Add(blocker.Trim()), "Duplicate investigation blocker");
        }
    }

    private static bool Contiguous(JsonNode location, string[] ids, Dictionary<string, List<JsonNode>> available)
    {
        ulong start = (ulong)location["start"]!["byte_offset"]!, end = (ulong)location["end"]!["byte_offset"]!;
        ulong line = (ulong)location["start"]!["line"]!, last = (ulong)location["end"]!["line"]!;
        if (ids.Length is 0 or > 32 || end <= start || end - start > 65536 || line == 0 || last < line || last - line > 400) return false;
        var ranges = new List<JsonNode>(ids.Length);
        foreach (var id in ids)
        {
            if (!available.TryGetValue(id, out var found) || found.Count != 1 || Str(found[0]["path"]) != Str(location["path"])) return false;
            ranges.Add(found[0]);
        }
        var cursor = location["start"]!;
        foreach (var range in ranges.OrderBy(r => Num(r["start"]!["byte_offset"])))
        {
            var finish = range["end"]!;
            if (!JsonNode.DeepEquals(range["start"], cursor) || Num(finish["byte_offset"]) <= Num(cursor["byte_offset"]) || Num(finish["byte_offset"]) > end) return false;
            cursor = finish;
        }
        return JsonNode.DeepEquals(cursor, location["end"]);
    }

    private static string BoundRoot(string root)
    {
        root = ChangedPaths.Resolve(Path.GetFullPath(root));
        if (!Path.Exists(root)) throw new DirectoryNotFoundException($"Missing review source root {root}");
        return root;
    }

    private static string ArtifactPath(string root, string relative)
    {
        Require(!Path.IsPathRooted(relative) && !relative.StartsWith(@"\\", StringComparison.Ordinal) &&
            !(relative.Length >= 2 && char.IsAsciiLetter(relative[0]) && relative[1] == ':') &&
            !relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Contains(".."), "Invalid review source path");
        string path = ChangedPaths.Resolve(Path.Combine(root, relative));
        ChangedPaths.Relative(root, path);
        return path;
    }

    private static void ValidateSourceExcerpts(string root, JsonObject[] results)
    {
        root = BoundRoot(root);
        var sources = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var artifact in results.SelectMany(r => Objects(r["investigation"]!["decisive_artifacts"])))
        {
            string path = ArtifactPath(root, Str(artifact["location"]!["path"])!);
            if (!sources.TryGetValue(path, out var source))
                sources.Add(path, source = ChangedSnapshot.Utf8.GetString(File.ReadAllBytes(path)).Replace("\r\n", "\n"));
            Require(source.Contains(Str(artifact["excerpt"])!.Replace("\r\n", "\n"), StringComparison.Ordinal), "Retrieved excerpt does not match current source");
        }
    }
}
