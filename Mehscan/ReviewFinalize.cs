using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Unicode;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    public static void FinalizeDraft(string path, string draftPath, string journalDirectory, string root, string output)
    {
        var request = BindRequest(path, root);
        var draft = Read(draftPath);
        var responses = draft.ValueKind == JsonValueKind.Object && draft.TryGetProperty("schema_version", out _)
            ? FindingContract.ReadReview(draft, "PathReviewBundleResponseSet")
            : ExpandBrief(request, FindingContract.ReadReview(draft, "BriefReviewSet"), root);
        Require(Str(responses["schema_version"]) == "1.3", "Finalization requires a schema 1.3 draft");
        root = BoundRoot(root);
        foreach (var result in Objects(responses["results"]))
        {
            string id = Str(result["review_id"])!;
            Require(id.IndexOfAny(['/', '\\']) < 0 && !id.Contains("..", StringComparison.Ordinal) && !Path.IsPathRooted(id),
                "Review ID cannot be used as a journal filename");
            var trace = result["investigation"] as JsonObject ?? throw new InvalidDataException("Missing draft investigation");
            Require(trace["journal_summary"] == null, "Draft journal summary must be null");
            trace["journal_summary"] = JournalSummary(journalDirectory, id + ".jsonl", root);
        }
        CheckAnswers(request, responses, root);
        MakePortable(responses);
        string parent = Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(output))!).FullName;
        string temp = Path.Combine(parent, ".mehscan-" + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                JsonSerializer.Serialize(stream, responses, OutputContext.Default.JsonObject);
            File.Move(temp, output, overwrite: true);
        }
        finally { File.Delete(temp); }
    }

    private static JsonObject JournalSummary(string directory, string name, string root)
    {
        ulong count = 0, failed = 0, empty = 0, truncated = 0, elapsed = 0;
        string path = Path.Combine(directory, name);
        if (Path.Exists(path))
        {
            string content = ChangedSnapshot.Utf8.GetString(File.ReadAllBytes(path));
            foreach (string line in SourceLines(content))
            {
                using var doc = JsonDocument.Parse(line);
                var item = doc.RootElement;
                Require(BoundRoot(Text(item, "root")) == root, $"Journal {name} belongs to another source root");
                elapsed = Add(elapsed, Number(item, "elapsed_ms"));
                count++;
                switch (Text(item, "status"))
                {
                    case "error": failed++; break;
                    case "ok":
                        if (item.TryGetProperty("output", out var value) && value.ValueKind == JsonValueKind.Object)
                        {
                            if (value.TryGetProperty("truncated", out var clip) && clip.ValueKind == JsonValueKind.True) truncated++;
                            else if (value.TryGetProperty("results", out var rows) && rows.ValueKind == JsonValueKind.Array && rows.GetArrayLength() == 0) empty++;
                        }
                        break;
                    default: throw new InvalidDataException($"Invalid query status in {name}");
                }
            }
        }
        return new() { ["file"] = name, ["query_count"] = count, ["failed_count"] = failed, ["empty_count"] = empty,
            ["truncated_count"] = truncated, ["elapsed_ms"] = elapsed };
    }

    private static JsonObject ExpandBrief(BoundRequest request, JsonObject draft, string root)
    {
        var cache = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var rows = new JsonArray();
        foreach (var brief in Objects(draft["results"]))
        {
            string id = Str(brief["review_id"])!;
            if (!request.Anchors.TryGetValue(id, out var anchor)) throw new InvalidDataException($"Missing review {id}");
            string selected = Str(anchor["id"])!;
            var ids = new List<string> { selected };
            var artifacts = new JsonArray();
            var leads = (JsonArray)brief["reviewer_origin_leads"]!.DeepClone();
            Require(leads.Count + brief["source_leads"]!.AsArray().Count <= 3, "Too many brief reviewer-origin leads");
            foreach (var reference in Objects(brief["evidence"])) ReadRange(reference);
            foreach (var lead in Objects(brief["source_leads"]))
            {
                int first = artifacts.Count;
                ReadRange(lead["evidence"]!);
                var location = Pick(artifacts[first]!["location"], "path", "start");
                location["end"] = Copy(artifacts[^1]!["location"]!["end"]);
                var full = Pick(lead, "question", "security_relevance", "distinct_from_review");
                full["location"] = location;
                full["artifact_ids"] = JsonStrings(ids.Skip(first + 1));
                leads.Add((JsonNode)full);
            }
            var trace = new JsonObject
            {
                ["citations"] = MapObjects(ids.Select(a => new JsonObject { ["artifact_id"] = a,
                    ["claim"] = a == selected ? "Selected operation under review." : "Source used for the verdict." })),
                ["reviewer_inferences"] = MapObjects(Claims(Str(brief["reason"])!).Select(c => new JsonObject
                    { ["claim"] = c, ["artifact_ids"] = JsonStrings(ids) })),
                ["reviewer_origin_leads"] = leads, ["blockers"] = Copy(brief["blockers"])
            };
            if (artifacts.Count > 0) trace["decisive_artifacts"] = artifacts;
            var result = Pick(brief, "review_id", "decision", "confidence", "summary", "checks");
            if (brief["diagnosis"] is {} diagnosis) result["diagnosis"] = diagnosis.DeepClone();
            result["selected_anchor_id"] = selected;
            result["investigation"] = trace;
            rows.Add((JsonNode)result);

            void ReadRange(JsonNode reference)
            {
                string relative = Str(reference["path"])!;
                string path = ArtifactPath(BoundRoot(root), relative);
                if (!cache.TryGetValue(path, out var bytes))
                {
                    bytes = File.ReadAllBytes(path);
                    Require(Utf8.IsValid(bytes), "Brief evidence must be UTF-8 text");
                    cache.Add(path, bytes);
                }
                foreach (var (location, excerpt) in BriefSource(bytes, relative, (ulong)reference["start_line"]!, (ulong)reference["end_line"]!))
                {
                    string artifactId = "review-source-" + (artifacts.Count + 1).ToString(CultureInfo.InvariantCulture);
                    artifacts.Add((JsonNode)new JsonObject { ["artifact_id"] = artifactId, ["location"] = location, ["excerpt"] = excerpt });
                    ids.Add(artifactId);
                }
            }
        }
        return new() { ["schema_version"] = "1.3", ["bundle_fingerprint"] = Copy(request.Bundle["bundle_fingerprint"]), ["results"] = rows };
    }

    private static IEnumerable<string> Claims(string reason)
    {
        Require(reason.EnumerateRunes().Count() <= 4000, "Brief reason exceeds 4000 characters");
        var current = new StringBuilder();
        int length = 0;
        foreach (string word in reason.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            int size = word.EnumerateRunes().Count();
            Require(size <= 500, "Brief reason contains a word longer than 500 characters");
            if (length != 0 && length + 1 + size > 500)
            {
                yield return current.ToString();
                current.Clear();
                length = 0;
            }
            if (length != 0) { current.Append(' '); length++; }
            current.Append(word);
            length += size;
        }
        if (length > 0) yield return current.ToString();
    }

    private static List<(JsonObject Location, string Text)> BriefSource(byte[] bytes, string path, ulong first, ulong last)
    {
        Require(first > 0 && last >= first && last - first < 400, "Brief evidence must select 1 to 400 source lines");
        int start = 0;
        for (ulong line = 1; line < first; line++)
        {
            int next = bytes.AsSpan(start).IndexOf((byte)'\n');
            Require(next >= 0, "Brief evidence starts past end of file");
            start += next + 1;
        }
        int end = start;
        for (ulong remaining = last - first + 1; remaining > 0; remaining--)
        {
            if (end == bytes.Length)
            {
                Require(remaining == 1 && end > 0 && bytes[^1] == '\n', "Brief evidence ends past end of file");
                break;
            }
            int next = bytes.AsSpan(end).IndexOf((byte)'\n');
            end = next < 0 ? bytes.Length : end + next + 1;
        }
        Require(end > start && end - start <= 65536, "Brief excerpt is empty or exceeds 64 KiB");
        var records = new List<(JsonObject, string)>();
        ulong lineNumber = first, column = 1;
        int offset = start;
        JsonObject Pos() => new() { ["line"] = lineNumber, ["column"] = column, ["byte_offset"] = (ulong)offset };
        while (offset < end)
        {
            int begin = offset;
            var from = Pos();
            for (int chars = 0, newlines = 0; offset < end && chars < 4000 && newlines < 40; chars++)
            {
                Rune.DecodeFromUtf8(bytes.AsSpan(offset, end - offset), out Rune scalar, out int size);
                offset += size;
                if (scalar.Value == '\n') { newlines++; lineNumber++; column = 1; }
                else column++;
            }
            string excerpt = Encoding.UTF8.GetString(bytes, begin, offset - begin);
            if (!string.IsNullOrWhiteSpace(excerpt)) records.Add((new JsonObject { ["path"] = path.Replace('\\', '/'), ["start"] = from, ["end"] = Pos() }, excerpt));
        }
        Require(records.Count != 0, "Brief evidence is empty");
        return records;
    }
}
