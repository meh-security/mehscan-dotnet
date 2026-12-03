using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonArray LeadCandidates(JsonObject cache, JsonObject report)
    {
        var evidence = Objects(cache["scan"]!["evidence"]).ToDictionary(e => Str(e["id"])!, StringComparer.Ordinal);
        var subjects = cache["identity_catalog"]!["subjects"]!.AsObject();
        var byPath = subjects.Select(pair =>
        {
            var subject = pair.Value!;
            var anchor = evidence[Str(subject["anchor_id"])!]["location"]!;
            string? producer = Str(subject["source_anchor_id"]);
            var scope = producer == null ? anchor : evidence[producer]["location"]!;
            return (Id: pair.Key, Subject: subject, Anchor: anchor, Scope: scope, Producer: producer);
        }).ToLookup(review => Str(review.Scope["path"])!, StringComparer.Ordinal);
        var result = new JsonArray();
        foreach (var lead in Objects(report["leads"]))
        {
            var bindings = Objects(lead["location_bindings"]).Where(b => Str(b["status"]) == "bound" && b["first_line"] != null).ToArray();
            foreach (var binding in bindings)
            {
                var reviews = new JsonArray();
                foreach (var (id, subject, anchor, scope, producer) in byPath[Str(binding["path"])!])
                {
                    if (!CoversSourceStart(binding, scope)) continue;
                    if (producer != null && !bindings.Any(b => CoversSourceStart(b, anchor))) continue;
                    reviews.Add((JsonNode)new JsonObject { ["review_id"] = id, ["subject_key"] = Copy(subject["subject_key"]),
                        ["scope"] = Copy(scope), ["anchor"] = Copy(anchor) });
                }
                result.Add((JsonNode)new JsonObject { ["origin_id"] = Copy(lead["origin_id"]), ["scope_locator"] = Copy(binding["locator"]),
                    ["binding"] = Copy(binding), ["reviews"] = reviews });
            }
        }
        return result;
    }

    private static bool CoversSourceStart(JsonNode binding, JsonNode location) =>
        Str(binding["path"]) == Str(location["path"]) &&
        (ulong)(int)binding["first_line"]! <= Num(location["start"]?["line"]) &&
        (ulong)(int)binding["last_line"]! >= Num(location["start"]?["line"]);

    private static (JsonObject[] Rows, JsonArray Proposals) PrepareLeadMatches(JsonObject report, JsonArray candidates,
        JsonElement request, string reviewer, string batch)
    {
        var matches = Typed(request, "matches", JsonValueKind.Array);
        Require(matches.GetArrayLength() is >= 1 and <= 1000, "Expected one to 1000 lead matches");
        var leads = Objects(report["leads"]).ToDictionary(row => Str(row["origin_id"])!, StringComparer.Ordinal);
        var scoped = Objects(candidates).ToDictionary(row => (Str(row["origin_id"])!, Str(row["scope_locator"])!));
        var keys = new HashSet<(string, string)>();
        var rows = new List<JsonObject>();
        var proposals = new JsonArray();
        foreach (var match in matches.EnumerateArray())
        {
            ContractFields(match, "origin_id", "claim_id", "disposition", "reason", "scope_locator", "review_id", "question", "proposal");
            string origin = Text(match, "origin_id"), claim = Text(match, "claim_id"), reason = Text(match, "reason");
            ProjectReceipt.ValidateLabel(claim, "lead claim ID");
            PlanExplanation(reason);
            Require(leads.ContainsKey(origin) && keys.Add((origin, claim)), "Unknown or duplicate lead claim");
            string id = MemoryHash("review-lead-match/v1", batch, origin, claim);
            string disposition = Text(match, "disposition");
            var row = new JsonObject { ["match_id"] = id, ["origin_id"] = origin, ["claim_id"] = claim, ["reviewer"] = reviewer,
                ["disposition"] = disposition, ["reason"] = reason, ["artifact_sha256"] = Copy(report["artifact_sha256"]) };
            rows.Add(row);
            if (disposition is "unresolved" or "reassess")
            {
                string question = Text(match, "question");
                PlanExplanation(question);
                row["question"] = question;
            }
            else Require(!match.TryGetProperty("question", out _), "Supply question text in the source proposal or a pending lead");
            if (disposition == "unresolved")
            {
                Require(!match.TryGetProperty("scope_locator", out _) && !match.TryGetProperty("review_id", out _) &&
                    !match.TryGetProperty("proposal", out _), "An unresolved lead cannot claim a review or source binding");
                row["status"] = "unresolved";
                continue;
            }
            string locator = Text(match, "scope_locator");
            if (!scoped.TryGetValue((origin, locator), out var candidate))
                throw new InvalidDataException("Lead match requires a verified source line for this origin");
            var binding = candidate["binding"]!;
            row["scope"] = Copy(binding);
            if (disposition == "open")
            {
                Require(!match.TryGetProperty("review_id", out _), "New source questions cannot name an existing review");
                var proposal = JsonObject.Create(Typed(match, "proposal", JsonValueKind.Object))!;
                var anchor = proposal["anchor"] as JsonObject ?? throw new InvalidDataException("Missing lead source proposal anchor");
                ulong? first = Num(anchor["start_line"]), last = Num(anchor["end_line"]);
                Require(Str(anchor["path"]) == Str(binding["path"]) && first != null && last != null &&
                    first >= (ulong)(int)binding["first_line"]! && last <= (ulong)(int)binding["last_line"]!,
                    "Lead question anchor differs from the verified origin scope");
                row["question"] = Copy(proposal["question"]);
                proposal["key"] = id;
                row["proposal_key"] = Str(proposal["assignment_id"]) + ":" + id;
                row["status"] = "open";
                proposals.Add((JsonNode)proposal);
                continue;
            }
            Require(disposition is "link" or "reassess" && !match.TryGetProperty("proposal", out _), "Unknown lead match disposition or unexpected proposal");
            string review = Text(match, "review_id");
            var possible = Objects(candidate["reviews"]).ToArray();
            Require(possible.Length == 1 && Str(possible[0]["review_id"]) == review,
                "The proposed review does not uniquely match the verified lead scope");
            row["review_id"] = review;
            row["status"] = disposition == "link" ? "open" : "needs_reassessment";
        }
        return (rows.ToArray(), proposals);
    }
}
