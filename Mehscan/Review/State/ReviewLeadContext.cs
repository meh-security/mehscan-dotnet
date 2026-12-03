using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static void AddLeadDecisions(string journal, LocalSnapshot snapshot, string stream, JsonObject cache,
        JsonObject[] matches, WorkKnowledge selection, string? deployment)
    {
        if (!File.Exists(Path.Combine(journal, "transactions.jsonl"))) return;
        string key = StateStreamKey(Str(snapshot.Repository["repository_key"])!, stream);
        Journal(journal, key, false, project: state =>
        {
            state.LeadDecisions(key, snapshot, cache["identity_catalog"]!, matches, selection, deployment);
            return new();
        });
    }

    private static JsonObject ReassessmentPremise(JsonObject row)
    {
        var scope = row["scope"]!;
        string id = Str(row["match_id"])!;
        return new()
        {
            ["item_id"] = id, ["revision_id"] = id, ["parent_revision"] = null, ["key"] = id,
            ["author"] = Str(row["reviewer"]), ["origin"] = "inference", ["statement"] = Str(row["question"]),
            ["scope"] = new JsonObject { ["subject_key"] = Copy(row["subject_key"]) },
            ["source_sha256"] = new JsonObject { [Str(scope["path"])!] = Copy(scope["sha256"]) },
            ["evidence"] = JsonStrings([Str(row["artifact_sha256"]) + Str(scope["locator"])]),
            ["observed_at"] = null, ["expires_at"] = null, ["withdrawn"] = false
        };
    }

    private sealed partial class LocalReviewState
    {
        internal void LeadDecisions(string key, LocalSnapshot snapshot, JsonNode catalog, JsonObject[] matches, WorkKnowledge selection, string? deployment)
        {
            if (!streams.TryGetValue(key, out var stream)) return;
            CheckSharing(stream, selection.Sharing);
            var context = catalog["assessment_context"];
            foreach (var row in matches)
            {
                if (Str(row["review_id"]) is not { } review) continue;
                var identity = catalog["subjects"]![review]!;
                var subject = Subject(identity, context, (JsonNode?)deployment);
                if (!stream.Heads.TryGetValue(subject, out var heads)) continue;
                row["parent_decision_ids"] = JsonStrings(heads);
                if (heads.Count != 1)
                {
                    row["status"] = "needs_reassessment";
                    continue;
                }
                string id = heads.Single();
                var record = stream.Decisions[id]!;
                bool applicable = Str(record["source_fingerprint"]) == snapshot.Source &&
                    JsonNode.DeepEquals(record["repository"], snapshot.Repository) &&
                    JsonNode.DeepEquals(record["identity"], identity) &&
                    JsonNode.DeepEquals(record["assessment_context"], context);
                var prior = stream.Attempts.LastOrDefault(a => a.Admissions.Contains(id) && a.Status == "finished" && Str(a.Binding["deployment"]) == deployment);
                if (Str(row["disposition"]) == "reassess" || !applicable || prior == null || !Settled(record) ||
                    !selection.Premises(identity).SequenceEqual(prior.Premises.GetValueOrDefault(id) ?? []))
                {
                    row["status"] = "needs_reassessment";
                    continue;
                }
                row["status"] = "covered";
                row["prior_decision_id"] = id;
            }
        }
    }
}
