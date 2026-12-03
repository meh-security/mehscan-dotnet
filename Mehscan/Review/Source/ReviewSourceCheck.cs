using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    public static JsonObject SourceCheck(string root, string directory, string input, string? planPath, string? output = null)
    {
        root = BoundRoot(root);
        var cache = ReadInventoryCache(directory, root, out var fingerprint);
        var raw = JsonObject.Create(Read(input)) ?? throw new InvalidDataException("Source admission must be an object");
        if (planPath != null)
        {
            Require(!raw.ContainsKey("plan"), "Supply an embedded plan or --source-plan");
            raw["plan"] = JsonObject.Create(Read(planPath));
        }
        var (inspected, proposals, evidence) = ValidateSourceAdmission(root, cache, fingerprint, raw);
        if (output != null) return AdmitSourceQuestions(root, output, cache, fingerprint, inspected, proposals, evidence);
        return new() { ["source_validated_questions"] = evidence.Count, ["native_admission"] = false };
    }

    private static (JsonObject[] Inspected, JsonObject[] Proposals, List<JsonObject> Evidence) ValidateSourceAdmission(
        string root, JsonObject cache, string fingerprint, JsonObject raw)
    {
        var admission = FindingContract.ReadInventory(JsonSerializer.SerializeToElement(raw, OutputContext.Default.JsonObject), "Admission");
        var plan = admission["plan"]!;
        var expected = BuildSourcePlan(root, cache, fingerprint, Words(plan, "selected_review_ids").ToArray(), Flag(plan["include_supporting_source"]));
        Require(JsonNode.DeepEquals(plan, expected), "Source plan is stale or altered");
        var assigned = Objects(plan["assignments"]).ToDictionary(a => Str(a["id"])!, a => Objects(a["windows"]).ToArray(), StringComparer.Ordinal);
        var inspected = Objects(admission["inspected"]).ToArray();
        var all = assigned.Values.SelectMany(w => w).Concat(inspected).ToLookup(w => Str(w["path"])!, StringComparer.Ordinal);
        foreach (var cite in Objects(admission["assessment_evidence"])) CheckVisible(cite, all[Str(cite["path"])!]);
        var proposals = Objects(admission["proposals"]).ToArray();
        Require(proposals.Length <= 1000, "Too many source questions");
        HashSet<(string, string)> keys = [];
        foreach (var proposal in proposals)
        {
            string assignment = Str(proposal["assignment_id"])!;
            if (!assigned.TryGetValue(assignment, out var windows)) throw new InvalidDataException("Unknown source assignment");
            CheckVisible(proposal["anchor"]!, windows);
            var evidence = Objects(proposal["evidence"]).ToArray();
            Require(evidence.Length is >= 1 and <= 8, "Source question requires inspected supporting evidence");
            foreach (var cite in evidence) CheckVisible(cite, windows.Concat(inspected));
            Require(keys.Add((assignment, Str(proposal["key"])!)), "Duplicate source proposal key");
        }
        return (inspected, proposals, QuestionEvidence(root, inspected, proposals));
    }

    private static void CheckVisible(JsonNode citation, IEnumerable<JsonObject> windows)
    {
        string path = Str(citation["path"])!, quote = Str(citation["quote"])!;
        ulong first = (ulong)citation["start_line"]!, last = (ulong)citation["end_line"]!;
        Require(!string.IsNullOrWhiteSpace(quote) && Encoding.UTF8.GetByteCount(quote) <= 65536 && first > 0 && first <= last && last - first < 400,
            "Source question requires a bounded nonempty citation");
        var rows = new string?[checked((int)(last - first + 1))];
        foreach (var window in windows)
        {
            if (Str(window["path"]) != path) continue;
            ulong line = (ulong)window["start_line"]!;
            foreach (var text in Str(window["text"])!.Split('\n'))
            {
                if (line >= first && line <= last) rows[(int)(line - first)] = text;
                line++;
            }
        }
        Require(rows.All(s => s != null) && string.Join('\n', rows).Contains(quote.Replace("\r\n", "\n", StringComparison.Ordinal), StringComparison.Ordinal),
            "Source question cites unseen or mismatched source");
    }
}
