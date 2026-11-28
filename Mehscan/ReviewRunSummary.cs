using System.Collections.Frozen;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed record ReviewedAnswer(JsonObject Result, JsonObject Review, JsonObject Anchor, string Family, string Kind)
    {
        public string Id => Str(Result["review_id"])!;
        public string Decision => Str(Result["decision"])!;
        public string Confidence => Str(Result["confidence"])!;
        public JsonNode Trace => Result["investigation"]!;
        public bool Clipped => Flag(Review["truncation"]?["decision_critical"]);
    }

    private static string FilenameIn(string directory, string name)
    {
        Require(name.Length > 0 && name is not ("." or "..") && !name.AsSpan().ContainsAny("/\\:"), "Invalid bundle filename");
        directory = ChangedPaths.Resolve(Path.GetFullPath(directory));
        string file = ChangedPaths.Resolve(Path.Combine(directory, name));
        ChangedPaths.Relative(directory, file);
        return file;
    }

    public static JsonObject Summary(string directory, string? responses, string? root, bool partial) =>
        ReadRun(directory, responses, root, partial, null, out _);

    private static JsonObject ReadRun(string directory, string? responses, string? root, bool partial,
        Action<BoundRequest, JsonObject>? consume, out JsonObject manifest)
    {
        manifest = FindingContract.ReadReview(Read(Path.Combine(directory, "manifest.json")), "PathReviewBundleManifest");
        JsonElement? binding = manifest["impact_scope"] is JsonObject scope ? ValidateRunBinding(directory, scope, root) : null;
        var entries = Objects(manifest["bundles"]).ToArray();
        string job = Str(manifest["job_fingerprint"])!;
        var order = ChangedSnapshot.PathOrder;
        var deferred = Words(manifest, "deferred_review_ids").Order(order).ToArray();
        ulong scheduled = (ulong)manifest["review_count"]!, admitted = (ulong)manifest["admitted_review_count"]!;
        Require((ulong)entries.Length == (ulong)manifest["bundle_count"]! && scheduled == entries.Aggregate(0UL, (n, e) => checked(n + (ulong)e["review_count"]!)),
            "Manifest review or bundle counts do not match its entries");
        ulong expected = checked(scheduled + (ulong)deferred.Length);
        Require(admitted == 0 || admitted == expected, "Manifest admission count mismatch");
        Require(deferred.Distinct().Count() == deferred.Length && !entries.SelectMany(e => Words(e, "review_ids")).Intersect(deferred).Any(),
            "Scheduled and deferred review identities overlap");

        var hashes = new SortedDictionary<string, string>(order);
        var answers = new SortedDictionary<string, ReviewedAnswer>(order);
        var missing = new SortedSet<string>(order);
        foreach (var entry in entries)
        {
            string name = Str(entry["filename"])!;
            byte[] bytes = File.ReadAllBytes(FilenameIn(Path.Combine(directory, "requests"), name));
            if (binding is {} map) CheckRequestBytes(map, name, bytes);
            var bundle = ParseBundle(bytes);
            Require(JsonNode.DeepEquals(manifest["impact_scope"], bundle["impact_scope"]) &&
                JsonNode.DeepEquals(bundle["review_ids"], entry["review_ids"]) && (ulong)bundle["review_ids"]!.AsArray().Count == (ulong)entry["review_count"]! &&
                Str(bundle["job_fingerprint"]) == job && Str(bundle["bundle_fingerprint"]) == Str(entry["bundle_fingerprint"]), "Bundle does not match its manifest entry");
            JsonElement raw;
            try { raw = Read(FilenameIn(responses ?? Path.Combine(directory, "responses"), name)); }
            catch (IOException e) when (partial && e is FileNotFoundException or DirectoryNotFoundException)
            {
                missing.UnionWith(Words(entry, "review_ids"));
                continue;
            }
            var set = FindingContract.ReadReview(raw, "PathReviewBundleResponseSet");
            var request = BindRequest(bundle);
            CheckAnswers(request, set, root);
            consume?.Invoke(request, set);
            Require(hashes.TryAdd(Str(bundle["bundle_fingerprint"])!, ResponseFingerprint(set)), "Duplicate completed bundle");
            foreach (var result in Objects(set["results"]))
            {
                string id = Str(result["review_id"])!;
                Require(answers.TryAdd(id, new(result, request.Reviews[id], request.Anchors[id], Str(bundle["category"]!["capability"])!,
                    Str(bundle["category"]!["review_kind"])!)), $"Repeated review across bundles: {id}");
            }
        }
        Require((ulong)answers.Count + (ulong)missing.Count == scheduled, "Review work accounting does not match the validated selection");
        var rows = answers.Values.ToArray();
        var groups = IssueGroups(rows);
        var warnings = QualityWarnings(rows).ToList();
        if (hashes.Count != entries.Length)
            (manifest["scope"] ??= new JsonArray()).AsArray().Add((JsonNode)$"Partial triage: {hashes.Count}/{entries.Length} bundles and {rows.Length}/{scheduled} reviews completed; unreviewed bundles are excluded, not dismissed.");
        if (consume is null) warnings.AddRange(Words(manifest, "scope").Where(s => s.StartsWith("Partial triage:", StringComparison.Ordinal)));
        var hashRows = new JsonArray(hashes.Select(h => (JsonNode)new JsonArray((JsonNode)h.Key, (JsonNode)h.Value)).ToArray());
        var work = new JsonObject
        {
            ["complete"] = hashes.Count == entries.Length && missing.Count == 0 && deferred.Length == 0,
            ["admitted_review_count"] = expected, ["scheduled_bundle_count"] = entries.Length, ["scheduled_review_count"] = scheduled,
            ["completed_bundle_count"] = hashes.Count, ["completed_review_count"] = rows.Length, ["accepted_investigation_count"] = rows.Length,
            ["deferred_review_ids"] = JsonStrings(deferred), ["missing_review_ids"] = JsonStrings(missing), ["invalid_review_ids"] = new JsonArray(),
            ["blocked_review_ids"] = JsonStrings(rows.Where(r => r.Decision == "needs_review" &&
                (Str(r.Review["investigation"]!["readiness"]) == "blocked" || Words(r.Trace, "blockers").Any() || Num(r.Trace["journal_summary"]?["failed_count"]) > 0)).Select(r => r.Id)),
            ["truncated_review_ids"] = JsonStrings(rows.Where(r => r.Decision == "needs_review" && (r.Clipped || Num(r.Trace["journal_summary"]?["truncated_count"]) > 0)).Select(r => r.Id))
        };
        var report = new JsonObject
        {
            ["schema_version"] = "1.0", ["job_fingerprint"] = job,
            ["response_fingerprint"] = EvidenceId.Hash("review-run-response-", WireJson(new JsonArray((JsonNode)job, hashRows))),
            ["work"] = work, ["bundle_count"] = hashes.Count, ["review_count"] = rows.Length,
            ["issue_count"] = rows.Count(r => r.Decision == "issue"), ["not_issue_count"] = rows.Count(r => r.Decision == "not_issue"),
            ["needs_review_count"] = rows.Count(r => r.Decision == "needs_review"), ["issue_group_count"] = groups.Count, ["issue_groups"] = groups,
            ["results"] = MapObjects(rows.Select(r => (JsonObject)r.Result.DeepClone()))
        };
        var leads = new JsonArray();
        foreach (var row in rows)
            foreach (var lead in Objects(row.Trace["reviewer_origin_leads"]).OrderBy(l => Str(l["question"])!, order))
            {
                var record = (JsonObject)lead.DeepClone();
                record["origin_review_id"] = row.Id;
                leads.Add((JsonNode)record);
            }
        if (leads.Count > 0) report["reviewer_origin_leads"] = leads;
        var families = Measurements(entries, rows);
        if (families.Count > 0) report["family_measurements"] = families;
        if (warnings.Count > 0) report["quality_warnings"] = JsonStrings(warnings);
        MakePortable(report);
        return report;
    }

    private static string DebugLabel(string wire) => string.Concat(wire.Split('_').Select(s => char.ToUpperInvariant(s[0]) + s[1..]));

    private static JsonArray IssueGroups(ReviewedAnswer[] rows)
    {
        var order = ChangedSnapshot.PathOrder;
        var groups = rows.Where(r => r.Decision == "issue").GroupBy(r =>
        {
            var loc = r.Anchor["location"]!;
            string capability = Str(r.Review["candidate"]?["capability"] ?? r.Anchor["capability"])!;
            return string.Create(CultureInfo.InvariantCulture, $"{DebugLabel(capability)}\0{Str(loc["path"])}\0{Num(loc["start"]!["byte_offset"])}:{Num(loc["end"]!["byte_offset"])}\0{Str(r.Anchor["rule_id"])}");
        }).OrderBy(g => g.Key, order);
        return MapObjects(groups.Select(group =>
        {
            var first = group.First();
            IEnumerable<string> Cwes(ReviewedAnswer row)
            {
                if (row.Review["candidate"] is {} candidate) return Words(candidate, "cwe_candidates");
                var anchors = Words(row.Review, "anchor_evidence_ids").ToHashSet(StringComparer.Ordinal);
                return Objects(row.Review["evidence"]).Where(e => anchors.Contains(Str(e["id"])!)).SelectMany(e => Words(e, "cwe_candidates"));
            }
            return new JsonObject
            {
                ["id"] = EvidenceId.Hash("bundle-issue-group-", group.Key), ["invariant_id"] = Copy(first.Anchor["rule_id"]),
                ["confidence"] = group.Any(r => r.Confidence == "low") ? "low" : group.Any(r => r.Confidence == "medium") ? "medium" : "high",
                ["capability"] = Copy(first.Review["candidate"]?["capability"] ?? first.Anchor["capability"]), ["location"] = Copy(first.Anchor["location"]),
                ["review_ids"] = JsonStrings(group.Select(r => r.Id)), ["review_kinds"] = JsonStrings(group.Select(r =>
                    r.Review["candidate"] != null ? "path" : "observation").Distinct().Order(order)),
                ["cwe_candidates"] = JsonStrings(group.SelectMany(Cwes).Distinct().Order(order))
            };
        }));
    }

    private static readonly Lazy<FrozenDictionary<string, int>> FamilyOrder = new(() =>
    {
        using var stream = typeof(ReviewBundles).Assembly.GetManifestResourceStream("finding-report.schema.json")!;
        using var doc = JsonDocument.Parse(stream);
        return doc.RootElement.GetProperty("$defs").GetProperty("Capability").GetProperty("enum").EnumerateArray()
            .Select((value, i) => (Name: value.GetString()!, Index: i)).ToFrozenDictionary(v => v.Name, v => v.Index, StringComparer.Ordinal);
    });

    private static JsonArray Measurements(JsonObject[] entries, ReviewedAnswer[] rows)
    {
        var families = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        JsonObject Family(string capability)
        {
            if (families.TryGetValue(capability, out var found)) return found;
            var measurement = new JsonObject { ["capability"] = capability };
            foreach (string field in new[] { "scheduled_review_count", "completed_review_count", "resolved_review_count", "issue_count", "not_issue_count",
                "needs_review_count", "lookup_count", "failed_lookup_count", "truncated_lookup_count", "empty_lookup_count", "lookup_elapsed_ms",
                "returned_artifact_bytes", "reviewer_origin_lead_count" }) measurement[field] = 0UL;
            families[capability] = measurement;
            return measurement;
        }
        static void Increment(JsonObject family, string field, ulong count = 1) => family[field] = (ulong)family[field]! + count;
        foreach (var entry in entries) Increment(Family(Str(entry["category"]!["capability"])!), "scheduled_review_count", (ulong)entry["review_count"]!);
        foreach (var row in rows)
        {
            var family = Family(row.Family);
            Increment(family, "completed_review_count");
            Increment(family, row.Decision + "_count");
            if (row.Decision != "needs_review") Increment(family, "resolved_review_count");
            if (row.Trace["journal_summary"] is {} journal)
            {
                Increment(family, "lookup_count", (ulong)journal["query_count"]!);
                Increment(family, "failed_lookup_count", (ulong)journal["failed_count"]!);
                Increment(family, "truncated_lookup_count", (ulong)journal["truncated_count"]!);
                Increment(family, "empty_lookup_count", (ulong)journal["empty_count"]!);
                Increment(family, "lookup_elapsed_ms", (ulong)journal["elapsed_ms"]!);
            }
            foreach (var art in Objects(row.Trace["decisive_artifacts"])) Increment(family, "returned_artifact_bytes", (ulong)Encoding.UTF8.GetByteCount(Str(art["excerpt"])!));
            Increment(family, "reviewer_origin_lead_count", (ulong)Objects(row.Trace["reviewer_origin_leads"]).Count());
        }
        return MapObjects(families.OrderBy(p => FamilyOrder.Value[p.Key]).Select(p => p.Value));
    }

    private static IEnumerable<string> QualityWarnings(ReviewedAnswer[] rows)
    {
        if (rows.Length == 0) yield break;
        var decisions = rows.GroupBy(r => r.Decision).OrderByDescending(g => g.Count()).ToArray();
        if (rows.Length >= 10 && decisions.Length == 1) yield return "degenerate_decisions: every review received the same decision";
        if (rows.Length >= 10 && decisions[0].Count() * 10L >= rows.Length * 9L)
            yield return $"dominant_decision: {DebugLabel(decisions[0].Key)} accounts for {decisions[0].Count()} of {rows.Length} reviews in this selected sample. This distribution alone does not establish model error or require re-triage.";
        var kinds = rows.GroupBy(r => r.Kind).ToArray();
        if (kinds.Length > 1 && rows.All(r => r.Confidence == rows[0].Confidence)) yield return "uniform_confidence: every review received the same confidence";
        if (rows.Length >= 10)
        {
            var unique = rows.Select(r => string.Join(' ', Str(r.Result["summary"])!.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)))
                .Select(s => string.Create(s.Length, s, (span, input) => { for (int i = 0; i < span.Length; i++) span[i] = char.IsAsciiLetterUpper(input[i]) ? char.ToLowerInvariant(input[i]) : input[i]; }))
                .Distinct().Take(3).Count();
            if (unique <= 2) yield return $"low_summary_diversity: {rows.Length} reviews use only {unique} normalized summaries";
        }
        var majority = kinds.Select(g => (Total: g.Count(), Group: g.GroupBy(r => r.Decision).MaxBy(d => d.Count())!)).ToArray();
        if (majority.Select(m => m.Group.Key).Distinct().Count() > 1)
        {
            if (majority.All(m => m.Group.Count() == m.Total)) yield return "review_kind_correlation: decision is perfectly determined by review kind";
            else if (majority.All(m => m.Group.Count() * 10L >= m.Total * 9L)) yield return "strong_review_kind_correlation: each review kind is at least 90% determined by a different decision";
        }
        if (rows.Count(r => r.Confidence == "low" && !r.Clipped) * 4L >= rows.Length * 3L)
            yield return "low_confidence_without_critical_truncation: at least 75% of reviews are low confidence without decision-critical clipping";
    }
}
