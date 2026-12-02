using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static string Digest(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    private static JsonObject ReadInventoryCache(string directory, string root, out string inputFingerprint) =>
        ValidateInventoryCache(Read(Path.Combine(directory, "scan-cache.json")), root, out inputFingerprint);

    private static JsonObject ValidateInventoryCache(JsonElement document, string root, out string inputFingerprint)
    {
        var cache = FindingContract.ReadInventory(document);
        root = BoundRoot(root);
        Require(Str(cache["schema_version"]) == "38", "Unsupported review inventory version");
        Require((Str(cache["rule_catalog_revision"]) ?? CatalogPack.LegacyRevision) == CatalogPack.Current.Revision,
            "Rule catalog changed; rebuild the review inventory");
        var scan = cache["scan"]!.AsObject();
        if (scan["impact_scope"] is JsonObject scope) CheckSnapshot(scope, root);
        var coverage = scan["coverage"]!;
        var languages = coverage["languages"]!;
        Require(!Objects(coverage["files"]).Any(f => Str(f["language"]) == "kotlin" &&
            Str(f["reason"]) == "source analysis unavailable for this language") &&
            (!HasAnalyzedLanguage(languages["kotlin"]) || Str(cache["kotlin_effect_revision"]) == KotlinScanner.ReviewRevision),
            "Kotlin evidence coverage changed; rebuild the review inventory");
        Require(languages["cpp"] == null || Str(cache["cpp_effect_revision"]) is NativeEvidence.ReviewRevision or "exceptional-collection-cleanup-v3",
            "C++ inventory configuration changed");
        string? rustRevision = Str(cache["rust_configuration_revision"]);
        Require(!HasAnalyzedLanguage(languages["rust"]) || rustRevision is "typed-source-and-raw-memory-v22" or
            "managed-rust-source-v1" or "managed-rust-source-v2" or "managed-rust-source-v3" or RustSourceScanner.ReviewRevision,
            "Source inventory configuration changed");
        Require(RepositoryFingerprint(root) == Str(cache["source_fingerprint"]), "Review inventory is stale: source files changed");
        ValidateSourceQuestions(root, cache);
        inputFingerprint = InventoryFingerprint(cache);
        return cache;
    }

    private static bool HasAnalyzedLanguage(JsonNode? language) =>
        Num(language?["scanned"]) > 0 || Num(language?["parse_failed"]) > 0 || Num(language?["evidence"]) > 0;

    private static string InventoryFingerprint(JsonObject cache)
    {
        if (!Flag(cache["portable_input_fingerprint"])) return Digest(WireJson(cache));
        // v38 includes a compatibility field in the digest, in declaration order.
        var binding = (JsonObject)cache.DeepClone();
        binding["scan"]!["root"] = ".";
        foreach (var row in Objects(binding["scan"]!["coverage"]!["cwe"]))
            if (row["level"] == null) row.Insert(1, "level", (JsonNode)"partial");
        return Digest(WireJson(binding));
    }

    private const string SourceQuestionRule = "model-discovered-security-question";

    private static void ValidateSourceQuestions(string root, JsonObject cache)
    {
        var actual = Objects(cache["scan"]!["evidence"]).Where(e => Str(e["rule_id"]) == SourceQuestionRule)
            .ToDictionary(e => Str(e["id"])!, StringComparer.Ordinal);
        if (cache["source_inputs"] is not {} binding)
        {
            Require(actual.Count == 0, "Model questions require a source binding");
            return;
        }
        Require(JsonNode.DeepEquals(binding["source_fingerprint"], cache["source_fingerprint"]), "Source discovery binding changed");
        var expected = QuestionEvidence(root, Objects(binding["additional_sources"]), Objects(binding["questions"]))
            .GroupBy(e => Str(e["id"])!).ToDictionary(g => g.Key, g => g.Last(), StringComparer.Ordinal);
        Require(expected.Count == actual.Count && expected.All(p => JsonNode.DeepEquals(p.Value, actual.GetValueOrDefault(p.Key))),
            "Model question evidence differs from its source binding");
    }

    private static List<JsonObject> QuestionEvidence(string root, IEnumerable<JsonObject> windows, IEnumerable<JsonObject> questions)
    {
        var supplied = windows.ToArray();
        var proposals = questions.ToArray();
        if (supplied.Length == 0 && proposals.Length == 0) return [];
        var delivered = supplied.Select(w => Str(w["path"])!).ToHashSet(StringComparer.Ordinal);
        var discovered = new Repository(root).Discover().Where(f => delivered.Contains(f.Relative) || Repository.IsReviewText(f))
            .ToDictionary(f => f.Relative, StringComparer.Ordinal);
        var files = new Dictionary<string, SourceText>(StringComparer.Ordinal);
        SourceText Source(string path)
        {
            if (files.TryGetValue(path, out var source)) return source;
            if (!discovered.TryGetValue(path, out var file)) throw new InvalidDataException($"Source question refers to unavailable repository file {path}");
            source = new SourceText(file);
            files.Add(path, source);
            return source;
        }
        (string Text, SourceMatch Slice) Lines(JsonNode citation)
        {
            string path = Str(citation["path"])!;
            ulong first = (ulong)citation["start_line"]!, last = (ulong)citation["end_line"]!;
            Require(first > 0 && last >= first && last <= int.MaxValue && last - first < 400, "Invalid source review interval");
            var slice = Source(path).Slice((int)first, (int)last, out var clipped);
            Require(!clipped && slice.LineRange?.EndLine == (int)last, "Source review window exceeds file or byte limit");
            return (string.Join('\n', SourceLines(slice.Text)), slice);
        }
        SourceMatch Citation(JsonNode citation)
        {
            var window = Lines(citation);
            string quote = Str(citation["quote"])!;
            Require(!string.IsNullOrWhiteSpace(quote) && Encoding.UTF8.GetByteCount(quote) <= 65536 &&
                window.Text.Contains(quote.Replace("\r\n", "\n", StringComparison.Ordinal), StringComparison.Ordinal), "Source question cites mismatched source");
            return window.Slice;
        }
        foreach (var w in supplied)
        {
            var source = Source(Str(w["path"])!);
            Require(Str(w["source_sha256"]) == Convert.ToHexStringLower(SHA256.HashData(source.Bytes)) && Str(w["text"]) == Lines(w).Text,
                "Additional review source changed");
        }
        List<JsonObject> expected = [];
        foreach (var q in proposals)
        {
            foreach (string key in new[] { "key", "question", "mechanism", "consequence" })
            {
                string value = Str(q[key])!;
                Require(!string.IsNullOrWhiteSpace(value) && !value.Contains('\0') && Encoding.UTF8.GetByteCount(value) <= 1600, "Invalid source question");
            }
            var cwes = Words(q, "cwes").ToArray();
            Require(cwes.Length is >= 1 and <= 5 && cwes.All(c => c.StartsWith("CWE-", StringComparison.Ordinal) &&
                c.Length > 4 && c[4] != '0' && !c.AsSpan(4).ContainsAnyExceptInRange('0', '9')) && Str(q["priority"]) is "value" or "comprehensive",
                "Invalid source question classification");
            var anchor = Citation(q["anchor"]!);
            foreach (var c in Objects(q["evidence"])) Citation(c);
            var location = JsonSerializer.SerializeToNode(anchor.Location, OutputContext.Default.Location)!;
            string id = "ev-model-" + Digest(WireJson(new JsonArray(Copy(q["capability"]), Copy(q["cwes"]), Copy(q["question"]), location.DeepClone())));
            var fact = new JsonObject { ["role"] = "discovery_question", ["kind"] = "operand_boundary", ["location"] = location.DeepClone(),
                ["value"] = Copy(q["question"]), ["remaining_checks"] = new JsonArray((JsonNode)"model_proposal_not_native_flow_proof", Copy(q["mechanism"]), Copy(q["consequence"])) };
            expected.Add(new JsonObject { ["id"] = id, ["kind"] = "sensitive_operation", ["capability"] = Copy(q["capability"]), ["location"] = location,
                ["enclosing_symbol"] = "source question " + id, ["captures"] = new JsonObject { ["operation"] = new JsonObject { ["text"] = anchor.Text, ["location"] = location.DeepClone() } },
                ["cwe_candidates"] = Copy(q["cwes"]), ["tags"] = new JsonArray((JsonNode)"model-discovered-question", (JsonNode)("source-review-priority:" + Str(q["priority"]))),
                ["confidence"] = "medium", ["provenance"] = new JsonObject { ["resolution"] = "textual", ["engine"] = "mehscan source-validated model question 1", ["rule_version"] = 1 },
                ["context"] = new JsonObject { ["comment"] = false, ["operand_facts"] = new JsonArray((JsonNode)fact) }, ["rule_id"] = SourceQuestionRule });
        }
        return expected;
    }
}
