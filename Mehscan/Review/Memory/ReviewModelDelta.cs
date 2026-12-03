using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private const int MaxDeltaSnapshotBytes = 8 * 1024 * 1024;
    private const string ModelDeltaKind = "mehscan-model-delta-snapshot/v1";

    internal static JsonObject ModelDelta(string projectRun, string? baseline)
    {
        var project = ProjectReceipt.Resolve(projectRun);
        Require(Str(project["memory"]?["reason"]) != "temporary_mode", "Model delta requires persistent review memory");
        string root = BoundRoot(Str(project["source_root"])!);
        var cache = BoundProjectInventory(root, Str(project["inventory"])!, out string fingerprint);
        Require(Str(project["inventory_fingerprint"]) == fingerprint, "Model delta inventory differs from its project receipt");
        var source = CaptureSources(root, cache, fingerprint);
        string? deployment = Str(project["deployment"]), store = Str(project["memory_store"]);
        string stream = Str(project["stream"])!;
        var prior = baseline == null ? null : ReadModelDeltaBaseline(root, baseline);
        if (prior != null)
            Require(JsonNode.DeepEquals(prior["repository"], source.Repository) && Str(prior["stream"]) == stream &&
                Str(prior["deployment"]) == deployment, "Model delta baseline belongs to a different repository, stream or deployment");

        var subjects = cache["identity_catalog"]!["subjects"]!;
        JsonObject[] checks = [];
        try
        {
            using var memory = new MemoryReadScope { Guard = LockKnowledgeStore(root, source.Repository, ref store) };
            CheckStore(root, store!);
            if (File.Exists(store))
            {
                memory.Open(store!);
                SharingBinding(memory.Command!, source.Repository);
                checks = ReadModelWork(memory.Command!, root, source, deployment);
            }
        }
        catch (SqliteException e) { throw new InvalidDataException($"Local model delta database: {e.Message}", e); }

        var head = new JsonObject
        {
            ["kind"] = ModelDeltaKind, ["repository"] = Copy(source.Repository), ["stream"] = stream, ["deployment"] = deployment,
            ["source_fingerprint"] = source.Source, ["inventory_fingerprint"] = fingerprint, ["catalog_revision"] = CatalogPack.Current.Revision,
            ["checks"] = MapObjects(checks.OrderBy(c => Str(c["model_id"]), StringComparer.Ordinal)
                .ThenBy(c => Str(c["check_id"]), StringComparer.Ordinal).Select(check =>
                {
                    var row = Pick(check, "model_id", "model_revision", "check_id", "check_revision", "basis_id",
                        "status", "can_decide", "last_decision_id");
                    row["evidence"] = MapObjects(Objects(check["evidence"]).Select(
                        e => Pick(e, "id", "artifact", "path", "first_line", "last_line", "sha256", "deployment", "availability")));
                    row["linked_reviews"] = MapObjects(Words(check, "review_ids").Order(StringComparer.Ordinal).Select(id => new JsonObject
                    {
                        ["review_id"] = id, ["subject_key"] = Copy(subjects[id]?["subject_key"]), ["occurrence_key"] = Copy(subjects[id]?["occurrence_key"])
                    }));
                    return row;
                }))
        };
        head["snapshot_id"] = DeltaSnapshotId(ModelDeltaKind, head);
        if (prior != null) return CompareModelDelta(prior, head);
        Require(JsonSerializer.SerializeToUtf8Bytes(head, OutputContext.Default.JsonObject).Length < MaxDeltaSnapshotBytes,
            "Model delta snapshot exceeds the baseline size limit");
        return head;
    }

    private static string DeltaSnapshotId(string kind, JsonObject snapshot)
    {
        var content = snapshot.DeepClone().AsObject();
        content.Remove("snapshot_id");
        return MemoryHash(kind, content);
    }

    private static JsonObject ReadModelDeltaBaseline(string root, string path)
    {
        path = Path.GetFullPath(path);
        ProjectReceipt.Outside(root, path);
        using var doc = ParseIntake(ReadIntakeBytes(path, "Model delta baseline", MaxDeltaSnapshotBytes));
        var raw = doc.RootElement;
        ContractFields(raw, "kind", "repository", "stream", "deployment", "source_fingerprint", "inventory_fingerprint",
            "catalog_revision", "checks", "snapshot_id");
        var result = JsonObject.Create(raw.Clone())!;
        Require(Text(raw, "kind") == ModelDeltaKind && Text(raw, "snapshot_id") == DeltaSnapshotId(ModelDeltaKind, result),
            "Invalid model delta snapshot or digest");
        Require(HasHashPrefix(Text(raw, "source_fingerprint"), "review-sources-v1-") &&
            ValidPublishedHash(Text(raw, "inventory_fingerprint")) && ValidPublishedHash(Text(raw, "catalog_revision")), "Invalid model delta baseline binding");
        Typed(raw, "repository", JsonValueKind.Object);
        Text(raw, "stream");
        ModelNullableText(raw, "deployment");
        var identities = new HashSet<(string, string)>();
        foreach (var check in Array(raw, "checks"))
        {
            ContractFields(check, "model_id", "model_revision", "check_id", "check_revision", "basis_id", "status", "can_decide",
                "last_decision_id", "evidence", "linked_reviews");
            Require(identities.Add((Text(check, "model_id"), Text(check, "check_id"))) &&
                ValidPublishedHash(Text(check, "basis_id")) && TypedBool(check, "can_decide"), "Invalid or duplicate model delta check");
            Text(check, "model_revision");
            Text(check, "check_revision");
            Require(Text(check, "status") is "open" or "deferred" or "reopened" or "satisfied" or "violated" or "excluded",
                "Unknown model delta check status");
            ModelNullableText(check, "last_decision_id");
            foreach (var evidence in Array(check, "evidence"))
            {
                ContractFields(evidence, "id", "artifact", "path", "first_line", "last_line", "sha256", "deployment", "availability");
                string proof = Text(evidence, "artifact");
                ulong first = Number(evidence, "first_line"), last = Number(evidence, "last_line");
                Require(proof is "source" or "deployment" && first > 0 && last >= first && RelativeArtifactPath(Text(evidence, "path")) &&
                    ValidPublishedHash(Text(evidence, "sha256")) && Text(evidence, "availability") is "current" or "missing" or "changed" or "withdrawn" or "unavailable",
                    "Invalid model delta evidence");
                Text(evidence, "id");
                ModelNullableText(evidence, "deployment");
            }
            foreach (var link in Array(check, "linked_reviews"))
            {
                ContractFields(link, "review_id", "subject_key", "occurrence_key");
                Text(link, "review_id");
                string? subject = ModelNullableText(link, "subject_key"), occurrence = ModelNullableText(link, "occurrence_key");
                Require((subject == null) == (occurrence == null), "Incomplete model delta review binding");
            }
        }
        return result;

        static bool TypedBool(JsonElement row, string name) => Field(row, name).ValueKind is JsonValueKind.True or JsonValueKind.False;
    }

    private static JsonObject CompareModelDelta(JsonObject baseline, JsonObject head)
    {
        var before = Objects(baseline["checks"]).ToDictionary(CheckIdentity);
        var after = Objects(head["checks"]).ToDictionary(CheckIdentity);
        bool catalogChanged = Str(baseline["catalog_revision"]) != Str(head["catalog_revision"]);
        var results = new JsonArray();
        var work = new JsonArray();
        foreach (var key in before.Keys.Union(after.Keys).OrderBy(k => k.Model, StringComparer.Ordinal).ThenBy(k => k.Check, StringComparer.Ordinal))
        {
            var old = before.GetValueOrDefault(key);
            var current = after.GetValueOrDefault(key);
            var reasons = new List<string>();
            string disposition;
            if (current == null)
            {
                reasons.Add("check_removed");
                disposition = "removed";
            }
            else if (old == null)
            {
                reasons.Add("check_added");
                disposition = "added";
            }
            else
            {
                if (Str(old["check_revision"]) != Str(current["check_revision"])) reasons.Add("requirement_changed");
                foreach (string kind in new[] { "source", "deployment" })
                    if (!JsonNode.DeepEquals(EvidenceOf(old, kind), EvidenceOf(current, kind))) reasons.Add(kind + "_evidence_changed");
                if (reasons.Count == 0 && Str(old["basis_id"]) != Str(current["basis_id"])) reasons.Add("model_basis_changed");
                bool bindingChanged = !JsonNode.DeepEquals(old["linked_reviews"], current["linked_reviews"]);
                bool bindingMissing = Objects(current["linked_reviews"]).Any(r => r["subject_key"] == null);
                bool linkedCatalogChanged = catalogChanged && (Objects(old["linked_reviews"]).Any() || Objects(current["linked_reviews"]).Any());
                if (bindingChanged) reasons.Add("review_binding_changed");
                if (bindingMissing) reasons.Add("review_binding_unavailable");
                if (linkedCatalogChanged) reasons.Add("linked_review_catalog_changed");
                bool settled = SettledModelStatus(Str(current["status"])!) && Flag(current["can_decide"]);
                if (!settled) reasons.Add("check_pending");
                bool answered = settled && Str(current["last_decision_id"]) is {} decision && decision != Str(old["last_decision_id"]) &&
                    !bindingChanged && !bindingMissing && !linkedCatalogChanged;
                if (answered) reasons.Add("new_admitted_answer");
                disposition = answered ? "reassessed" : reasons.Count > 0 ? "recheck" : "retained";
            }
            var row = new JsonObject { ["model_id"] = key.Model, ["check_id"] = key.Check, ["disposition"] = disposition,
                ["reasons"] = JsonStrings(reasons), ["before"] = Copy(old), ["after"] = Copy(current) };
            results.Add((JsonNode)row);
            if (disposition is "added" or "recheck" or "removed") work.Add((JsonNode)Pick(row, "model_id", "check_id", "disposition", "reasons"));
        }
        return new()
        {
            ["schema_version"] = 1, ["scope"] = "modeled_obligations", ["baseline"] = DeltaBinding(baseline), ["head"] = DeltaBinding(head),
            ["catalog_changed"] = catalogChanged, ["checks"] = results, ["checks_to_review"] = work
        };

        static (string Model, string Check) CheckIdentity(JsonObject row) => (Str(row["model_id"])!, Str(row["check_id"])!);
        static JsonArray EvidenceOf(JsonObject check, string kind) =>
            MapObjects(Objects(check["evidence"]).Where(e => Str(e["artifact"]) == kind).Select(e => e.DeepClone().AsObject()));
        static JsonObject DeltaBinding(JsonObject snapshot) => Pick(snapshot, "snapshot_id", "repository", "stream", "deployment",
            "source_fingerprint", "inventory_fingerprint", "catalog_revision");
    }
}
