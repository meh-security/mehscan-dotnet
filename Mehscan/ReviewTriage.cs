using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed record BoundRequest(JsonObject Bundle, Dictionary<string, JsonObject> Reviews, Dictionary<string, JsonObject> Anchors);
    private static void Require(bool condition, string detail)
    {
        if (!condition) throw new InvalidDataException(detail);
    }

    private static BoundRequest BindRequest(string path, string? root)
    {
        byte[] bytes = File.ReadAllBytes(path);
        var bundle = ParseBundle(bytes);
        ValidateScope(path, bytes, bundle, root);
        return BindRequest(bundle);
    }

    private static JsonObject ParseBundle(byte[] bytes)
    {
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 128, AllowDuplicateProperties = false });
        var raw = document.RootElement;
        bool isPath = Text(raw, "review_kind") == "security_path";
        return FindingContract.ReadReview(raw, isPath ? "PathBundle" : "ObservationBundle");
    }

    private static BoundRequest BindRequest(JsonObject bundle)
    {
        bool isPath = Str(bundle["review_kind"]) == "security_path";
        Require(Str(bundle["schema_version"]) == "1.0" && Str(bundle["playbook_version"]) == "triage-buckets-v3", "Unsupported review bundle contract");
        var reviews = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (var review in Objects(bundle["reviews"])) reviews.TryAdd(Str(review["id"])!, review);
        var anchors = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (string id in Words(bundle, "review_ids"))
        {
            Require(bundle["review_playbooks"]![id] != null, $"Missing playbook for {id}");
            if (!reviews.TryGetValue(id, out var review)) throw new InvalidDataException($"Missing review {id}");
            JsonObject? anchor;
            if (isPath) anchor = review["candidate"]!["sink"]!.AsObject();
            else
            {
                var eligible = Words(review, "anchor_evidence_ids").ToHashSet(StringComparer.Ordinal);
                var evidence = Objects(review["evidence"]).Where(e => eligible.Contains(Str(e["id"])!));
                anchor = evidence.FirstOrDefault(e => Str(e["kind"]) == "sink") ??
                    evidence.FirstOrDefault(e => Str(e["kind"]) is "sensitive_operation" or "security_configuration");
            }
            anchors[id] = anchor ?? throw new InvalidDataException($"Missing selected anchor for {id}");
        }
        var request = new BoundRequest(bundle, reviews, anchors);
        if (bundle["identity_catalog"] is JsonObject catalog) ValidateIdentities(request, catalog);
        return request;
    }

    private static IEnumerable<string> Words(JsonNode node, string field) =>
        node[field] is JsonArray values ? values.Select(v => Str(v)!) : [];

    private static void ValidateIdentities(BoundRequest request, JsonObject catalog)
    {
        var repository = catalog["repository"]!;
        string? key = Str(repository["repository_key"]);
        foreach (var id in new[] { key, Str(repository["source_repository_key"]) }.OfType<string>())
            Require(id.Length > 0 && id.Trim() == id && Encoding.UTF8.GetByteCount(id) <= 512 && !id.Any(char.IsControl) &&
                !id.Contains("://", StringComparison.Ordinal) && !id.Contains('@') && !Path.IsPathFullyQualified(id), "Invalid identity repository key");
        string prefix = Str(repository["path_prefix"])!;
        var subjects = catalog["subjects"]!.AsObject();
        Require(Str(catalog["schema_version"]) == "1" && Str(catalog["assessment_context"]!["kind"]) == "source_only" &&
            Str(catalog["assessment_context"]!["source_boundary"]) == prefix && subjects.Count == request.Bundle["review_ids"]!.AsArray().Count,
            "Invalid native identity catalog contract");
        foreach (var (id, anchor) in request.Anchors)
        {
            var identity = subjects[id] ?? throw new InvalidDataException($"Missing native subject {id}");
            var occurrence = identity["occurrence"]!;
            var relationship = identity["relationship_scope"]!;
            var operation = occurrence["operation"]!;
            string continuity = Str(identity["continuity"])!;
            var location = anchor["location"]!;
            string expected = (prefix.Length > 0 ? prefix + "/" : "") + Str(location["path"]);
            string occurrenceKey = IdentityHash("mehscanFinding/v2", occurrence);
            string subjectKey = IdentityHash("mehscanSubject/v1", new JsonArray((JsonNode)occurrenceKey, Copy(relationship)));
            Require(occurrenceKey == Str(identity["occurrence_key"]) && subjectKey == Str(identity["subject_key"]) &&
                Str(occurrence["version"]) == "mehscanFinding/v2" && Str(occurrence["weakness_identity"]) == Str(anchor["rule_id"]) &&
                Str(operation["path"]) == expected && Str(identity["anchor_id"]) == Str(anchor["id"]) &&
                Str(occurrence["repository_key"]) == key, $"Identity tuple or anchor mismatch for {id}");
            if (continuity == "structural")
                Require(key != null && occurrence["snapshot_discriminator"] == null && Str(operation["normalization"]) == "typed_ast_tokens/v1" &&
                    (Str(relationship["kind"]) == "operation_question" || Str(relationship["source"]?["normalization"]) == "typed_ast_tokens/v1" &&
                    relationship["source_snapshot"] == null), $"Invalid structural identity for {id}");
            if (continuity == "unscoped") Require(key == null, $"Unscoped subject contradicts repository key for {id}");
            if (identity["primary_location_fingerprint"] is {} hint)
            {
                string hash = Str(hint["primary_location_line_hash"])!;
                int colon = hash.IndexOf(':');
                var primary = request.Reviews[id]["candidate"]?["primary_location"] ?? location;
                Require(JsonNode.DeepEquals(primary, hint["location"]) && colon is > 0 and <= 16 &&
                    hash.AsSpan(0, colon).IndexOfAnyExcept("0123456789abcdef") < 0 &&
                    ulong.TryParse(hash.AsSpan(colon + 1), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out ulong count) && count > 0,
                    $"Invalid primary location fingerprint for {id}");
            }
        }
    }

    private static string IdentityHash(string version, JsonNode value) => version + ":" +
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(WireJson(new JsonArray((JsonNode)version, value.DeepClone())))));

    private static string WireJson(JsonNode node) => WireJson(node, pretty: false);

    private static string WireJson(JsonNode node, bool pretty)
    {
        var text = new StringBuilder();
        Write(node);
        return text.ToString();
        void Indent(int depth)
        {
            if (pretty) text.Append('\n').Append(' ', depth * 2);
        }
        void Write(JsonNode? value, int depth = 0)
        {
            if (value is JsonObject obj)
            {
                text.Append('{');
                int index = 0;
                foreach (var (name, item) in obj)
                {
                    if (index++ > 0) text.Append(',');
                    Indent(depth + 1);
                    ChangedSnapshot.AppendJsonString(text, name);
                    text.Append(pretty ? ": " : ":");
                    Write(item, depth + 1);
                }
                if (index > 0) Indent(depth);
                text.Append('}');
            }
            else if (value is JsonArray array)
            {
                text.Append('[');
                for (int i = 0; i < array.Count; i++)
                {
                    if (i > 0) text.Append(',');
                    Indent(depth + 1);
                    Write(array[i], depth + 1);
                }
                if (array.Count > 0) Indent(depth);
                text.Append(']');
            }
            else if (value is JsonValue scalar && scalar.TryGetValue<string>(out string? s)) ChangedSnapshot.AppendJsonString(text, s);
            else text.Append(value?.ToJsonString() ?? "null");
        }
    }

    private static string ResponseFingerprint(JsonObject responses)
    {
        var results = Objects(responses["results"]).Select(r => (JsonObject)r.DeepClone()).ToList();
        var order = ChangedSnapshot.PathOrder;
        foreach (var result in results)
        {
            SortWords(result, "checks");
            if (result["investigation"] is not JsonObject trace) continue;
            SortObjects("decisive_artifacts", rows => rows.OrderBy(r => Str(r["artifact_id"])!, order));
            SortObjects("citations", rows => rows.OrderBy(r => Str(r["artifact_id"])!, order).ThenBy(r => Str(r["claim"])!, order));
            foreach (var inference in Objects(trace["reviewer_inferences"])) SortWords(inference, "artifact_ids");
            SortObjects("reviewer_inferences", rows => rows.OrderBy(r => Str(r["claim"])!, order)
                .ThenBy(r => Words(r, "artifact_ids"), Comparer<IEnumerable<string>>.Create(CompareIds)));
            foreach (var lead in Objects(trace["reviewer_origin_leads"])) SortWords(lead, "artifact_ids");
            SortObjects("reviewer_origin_leads", rows => rows.OrderBy(r => Str(r["question"])!, order)
                .ThenBy(r => Str(r["location"]!["path"])!, order).ThenBy(r => Num(r["location"]!["start"]!["line"]))
                .ThenBy(r => Num(r["location"]!["start"]!["column"])));
            SortWords(trace, "blockers");
            void SortObjects(string field, Func<IEnumerable<JsonObject>, IEnumerable<JsonObject>> sort)
            {
                if (trace[field] is not JsonArray { Count: > 1 } array) return;
                var sorted = sort(Objects(array)).ToArray();
                array.Clear();
                foreach (var item in sorted) array.Add((JsonNode)item);
            }
        }
        var payload = new JsonArray(Copy(responses["schema_version"]), Copy(responses["bundle_fingerprint"]),
            MapObjects(results.OrderBy(r => Str(r["review_id"])!, order)));
        return EvidenceId.Hash("review-response-", WireJson(payload));
        void SortWords(JsonNode obj, string field)
        {
            if (obj[field] is JsonArray { Count: > 1 }) obj[field] = JsonStrings(Words(obj, field).Order(order));
        }
        int CompareIds(IEnumerable<string>? left, IEnumerable<string>? right)
        {
            using var a = left!.GetEnumerator();
            using var b = right!.GetEnumerator();
            while (a.MoveNext())
            {
                if (!b.MoveNext()) return 1;
                int cmp = order.Compare(a.Current, b.Current);
                if (cmp != 0) return cmp;
            }
            return b.MoveNext() ? -1 : 0;
        }
    }

    public static JsonObject Triage(string path, string responsesPath, string? root, bool summary)
    {
        var request = BindRequest(path, root);
        var responses = FindingContract.ReadReview(Read(responsesPath), "PathReviewBundleResponseSet");
        var (issues, dismissed, open) = CheckAnswers(request, responses, root);
        var report = new JsonObject
        {
            ["response_fingerprint"] = ResponseFingerprint(responses), ["complete"] = true, ["issue_count"] = issues,
            ["not_issue_count"] = dismissed, ["needs_review_count"] = open
        };
        if (summary) report["review_ids"] = JsonStrings(Objects(responses["results"]).Select(r => Str(r["review_id"])!));
        else
        {
            report["schema_version"] = Copy(responses["schema_version"]);
            report["bundle_fingerprint"] = Copy(responses["bundle_fingerprint"]);
            responses.Remove("results", out var results);
            report["results"] = results;
        }
        MakePortable(report);
        return report;
    }

    private static (int Issues, int Dismissed, int Open) CheckAnswers(BoundRequest request, JsonObject responses, string? root)
    {
        Require(Str(responses["schema_version"]) == "1.3" && Str(responses["bundle_fingerprint"]) == Str(request.Bundle["bundle_fingerprint"]),
            "Response schema or bundle fingerprint mismatch");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int issues = 0, dismissed = 0, open = 0;
        var results = Objects(responses["results"]).ToArray();
        foreach (var result in results)
        {
            string id = Str(result["review_id"])!;
            if (!seen.Add(id) || !request.Anchors.TryGetValue(id, out var anchor)) throw new InvalidDataException($"Unknown or repeated review {id}");
            Require(Str(result["selected_anchor_id"]) == Str(anchor["id"]), $"Incorrect selected anchor for {id}");
            string decision = Str(result["decision"])!;
            ValidateVerdict(result, decision);
            ValidateTrace(result, request.Reviews[id], decision);
            switch (decision) { case "issue": issues++; break; case "not_issue": dismissed++; break; default: open++; break; }
        }
        Require(seen.Count == request.Anchors.Count, "Incomplete review bundle response");
        if (root != null) ValidateSourceExcerpts(root, results);
        return (issues, dismissed, open);
    }
}
