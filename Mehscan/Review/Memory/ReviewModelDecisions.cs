using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private const string ModelDecisionTable = "review_threat_model_decisions";

    internal static JsonObject ModelWork(string projectRun, string? model, string? input, bool history)
    {
        var project = ProjectReceipt.Resolve(projectRun);
        Require(Str(project["memory"]?["reason"]) != "temporary_mode", "Threat model work requires persistent review memory");
        string root = BoundRoot(Str(project["source_root"])!);
        var cache = BoundProjectInventory(root, Str(project["inventory"])!, out string fingerprint);
        Require(Str(project["inventory_fingerprint"]) == fingerprint, "Model work inventory differs from its project receipt");
        var snapshot = CaptureSources(root, cache, fingerprint);
        string? store = Str(project["memory_store"]), deployment = Str(project["deployment"]);
        if (input != null) ProjectReceipt.Outside(root, Path.GetFullPath(input));
        byte[]? bytes = input == null ? null : ReadIntakeBytes(input, "Model decision input", 32768);
        using var draft = bytes == null ? null : ParseIntake(bytes);
        if (draft != null) model = ModelText(draft.RootElement, "model_id");

        using var guard = LockKnowledgeStore(root, snapshot.Repository, ref store);
        var result = new JsonObject { ["deployment"] = deployment, ["source_fingerprint"] = snapshot.Source, ["checks"] = new JsonArray() };
        if (!File.Exists(store))
        {
            Require(draft == null, "Import the model before recording a decision");
            return result;
        }
        try
        {
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = store, Mode = draft == null ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWrite, Pooling = false
            }.ToString());
            db.Open();
            using var tx = db.BeginTransaction(deferred: draft == null);
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            SharingBinding(cmd, snapshot.Repository);
            var decisions = ReadModelDecisions(cmd, snapshot.RepositoryId, deployment, model);
            if (draft != null)
            {
                string id = MemoryHash("model-decision/v1", snapshot.RepositoryId, deployment, Sha256(bytes!));
                if (decisions.FirstOrDefault(d => Str(d["decision_id"]) == id) is {} prior)
                    return new() { ["decision"] = Copy(prior), ["replayed"] = true };
                var check = ReadModelWork(cmd, root, snapshot, deployment, model, decisions).FirstOrDefault(c => Str(c["check_id"]) == Text(draft.RootElement, "check_id"));
                var decision = SaveModelDecision(cmd, snapshot, draft.RootElement, id, check);
                tx.Commit();
                return new() { ["decision"] = decision, ["replayed"] = false };
            }
            result["checks"] = MapObjects(ReadModelWork(cmd, root, snapshot, deployment, model, decisions));
            if (history) result["decisions"] = MapObjects(decisions);
            return result;
        }
        catch (SqliteException e) { throw new InvalidDataException($"Local model work database: {e.Message}", e); }
    }

    private static JsonObject SaveModelDecision(SqliteCommand cmd, LocalSnapshot snapshot, JsonElement request, string id, JsonObject? check)
    {
        ContractFields(request, "schema_version", "model_id", "check_id", "basis_id", "parent_decision_id", "author", "status", "answer");
        Require(Number(request, "schema_version") == 1, "Unsupported model decision schema version");
        Require(check != null && Text(request, "basis_id") == Str(check["basis_id"]) &&
            ModelNullableText(request, "parent_decision_id") == Str(check["last_decision_id"]),
            "Model check, evidence or decision changed. Request fresh model work for this deployment.");
        Require(Flag(check!["can_decide"]), "A model decision requires current deciding evidence for this deployment");
        string author = Text(request, "author"), status = Text(request, "status"), answer = Text(request, "answer");
        ProjectReceipt.ValidateLabel(author, "model decision author");
        Require(author != "mehscan:review" && SettledModelStatus(status), "Expected an attributed satisfied, violated or excluded decision");
        PlanExplanation(answer);
        var decision = Pick(check, "model_id", "model_revision", "check_id", "check_revision", "deployment", "basis_id", "evidence");
        decision["decision_id"] = id;
        decision["parent_decision_id"] = Copy(check["last_decision_id"]);
        decision["source_fingerprint"] = snapshot.Source;
        decision["author"] = author;
        decision["status"] = status;
        decision["answer"] = answer;
        InstallMemorySql(cmd, "models");
        Execute(cmd, "INSERT INTO review_threat_model_decisions VALUES ($p0,$p1,$p2,$p3,$p4,$p5)", snapshot.RepositoryId,
            Str(decision["deployment"]) ?? "", Str(decision["model_id"]), Str(decision["check_id"]), id, WireJson(decision));
        return decision;
    }

    private static JsonObject[] ReadModelDecisions(SqliteCommand cmd, string repository, string? deployment, string? model)
    {
        if (!HasMemoryTable(cmd, ModelDecisionTable)) return [];
        Bind(cmd, """
            SELECT receipt_json FROM review_threat_model_decisions
            WHERE repository_id=$p0 AND deployment=$p1 AND ($p2 IS NULL OR model_id=$p2) ORDER BY rowid
            """, repository, deployment ?? "", model);
        var records = new List<JsonObject>();
        using var rows = cmd.ExecuteReader();
        while (rows.Read()) records.Add(JsonNode.Parse(rows.GetString(0))!.AsObject());
        return records.ToArray();
    }

    private static JsonObject[] ReadModelWork(SqliteCommand cmd, string root, LocalSnapshot snapshot, string? deployment, string? model = null,
        JsonObject[]? decisions = null)
    {
        if (!HasMemoryTable(cmd, ModelTable)) return [];
        var prior = (decisions ?? ReadModelDecisions(cmd, snapshot.RepositoryId, deployment, model))
            .ToLookup(d => (Str(d["model_id"])!, Str(d["check_id"])!));
        Bind(cmd, """
            SELECT model_id,revision FROM review_threat_model_revisions
            WHERE repository_id=$p0 AND is_head=1 AND ($p1 IS NULL OR model_id=$p1) ORDER BY model_id
            """, snapshot.RepositoryId, model);
        var heads = new List<(string Model, string Revision)>();
        using (var rows = cmd.ExecuteReader()) while (rows.Read()) heads.Add((rows.GetString(0), rows.GetString(1)));
        var result = new List<JsonObject>();
        var sources = new IntakeSources(root, snapshot);
        bool ranges = HasMemoryTable(cmd, "review_threat_model_source_ranges");
        foreach (var (id, revision) in heads)
        {
            var current = LoadModelNode(cmd, snapshot.RepositoryId, id, revision);
            foreach (var check in Objects(current["checks"]))
            {
                string? scope = Str(check["deployment"]) ?? Str(current["scope"]?["deployment"]);
                if (scope != null && scope != deployment) continue;
                string checkId = Str(check["id"])!, checkRevision = Str(check["revision"])!;
                var (basis, flows, references) = ModelBasis(current, check, deployment);
                var evidence = MapObjects(references.Select(reference => ModelEvidence(cmd, snapshot, sources, ranges, reference)));
                bool currentEvidence = evidence.Count > 0 && evidence.All(e => Str(e!["availability"]) == "current");
                bool deployEvidence = scope == null || evidence.Any(e => Str(e!["artifact"]) == "deployment" && Str(e["deployment"]) == scope);
                bool canDecide = currentEvidence && deployEvidence;
                string? missingFact = Str(check["missing_fact"]);
                string? outdatedReason = EvidenceChangeReason(evidence);
                string status = Str(check["status"])!, reason = missingFact ?? "Check the named requirement using its cited evidence.";
                string? answer = null;
                var previous = prior[(id, checkId)].LastOrDefault();
                if (previous != null || SettledModelStatus(status))
                {
                    string previousBasis = previous != null ? Str(previous["basis_id"])! : EmbeddedModelBasis(cmd, snapshot.RepositoryId, current, check, deployment);
                    if (canDecide && previousBasis == basis)
                    {
                        status = Str((previous ?? check)["status"])!;
                        answer = Str((previous ?? check)["answer"]);
                        reason = "The requirement and deciding evidence match the recorded answer.";
                    }
                    else
                    {
                        status = "reopened";
                        reason = outdatedReason ?? AvailabilityReason(evidence, deployEvidence) ?? "The requirement or deciding evidence changed.";
                    }
                }
                else if (!canDecide || status == "deferred")
                {
                    status = "deferred";
                    reason = outdatedReason != null ? outdatedReason + " Revalidate the scope before using the recorded question." :
                        missingFact ?? AvailabilityReason(evidence, deployEvidence) ?? reason;
                }
                else status = "open";

                var row = new JsonObject
                {
                    ["model_id"] = id, ["model_revision"] = revision, ["check_id"] = checkId, ["check_revision"] = checkRevision,
                    ["kind"] = Copy(check["kind"]), ["deployment"] = deployment, ["required_deployment"] = scope, ["basis_id"] = basis,
                    ["flows"] = flows, ["question"] = Copy(check["question"]), ["parameters"] = Copy(check["parameters"]),
                    ["status"] = status, ["answer"] = answer, ["reason"] = reason, ["can_decide"] = canDecide,
                    ["last_decision_id"] = Copy(previous?["decision_id"]), ["review_ids"] = Copy(check["review_ids"]), ["evidence"] = evidence
                };
                if (outdatedReason != null && missingFact != null) row["historical_missing_fact"] = missingFact;
                result.Add(row);
            }
        }
        return result.ToArray();
    }

    private static string? AvailabilityReason(JsonArray rows, bool deployEvidence)
    {
        if (!deployEvidence) return "Deciding evidence for this deployment is missing.";
        return rows.Count == 0 ? "Deciding evidence has not been cited." : null;
    }

    private static string? EvidenceChangeReason(JsonArray rows) =>
        rows.FirstOrDefault(e => Str(e!["availability"]) != "current") is {} unavailable ?
            $"Deciding evidence {Str(unavailable["id"])} is {Str(unavailable["availability"])}." : null;

    private static bool SettledModelStatus(string status) => status is "satisfied" or "violated" or "excluded";

    private static JsonObject LoadModelNode(SqliteCommand cmd, string repository, string id, string revision)
    {
        var saved = ReadModelRevision(cmd, repository, id, revision) ?? throw new InvalidDataException("Missing threat model revision");
        using var data = ParseIntake(saved.Bytes);
        return JsonObject.Create(data.RootElement.Clone())!;
    }

    private static (string Basis, JsonArray Flows, JsonObject[] Evidence) ModelBasis(JsonObject model, JsonObject check, string? deployment)
    {
        var flows = MapObjects(Objects(model["flows"]).Where(f => Words(f, "check_ids").Contains(Str(check["id"])))
            .Select(f => Pick(f, "id", "actor", "authority", "entry_point", "data", "trust_boundary", "protected_effect", "expected_control",
                "assumptions", "members", "disposition", "reopen_when")));
        var byId = Objects(model["evidence"]).ToDictionary(e => Str(e["id"])!, StringComparer.Ordinal);
        var citations = Words(check, "evidence_ids").Select(id => byId[id]).ToArray();
        string basis = MemoryHash("model-check-basis/v1", Copy(model["model_id"]), Copy(model["scope"]?["deployment"]), (JsonNode?)deployment,
            Copy(check), Copy(flows), MapObjects(citations.Select(c => c.DeepClone().AsObject())));
        return (basis, flows, citations);
    }

    private static string EmbeddedModelBasis(SqliteCommand cmd, string repository, JsonObject model, JsonObject check, string? deployment)
    {
        string id = Str(model["model_id"])!;
        var origin = model;
        while (Str(origin["parent_revision"]) is {} version)
        {
            var previous = LoadModelNode(cmd, repository, id, version);
            if (!Objects(previous["checks"]).Any(c => Str(c["id"]) == Str(check["id"]) && Str(c["revision"]) == Str(check["revision"]))) break;
            origin = previous;
        }
        return ModelBasis(origin, check, deployment).Basis;
    }

    private static JsonObject ModelEvidence(SqliteCommand cmd, LocalSnapshot snapshot, IntakeSources sources, bool ranges, JsonObject reference)
    {
        var evidence = reference.DeepClone().AsObject();
        string digest = Str(reference["sha256"])!, path = Str(reference["path"])!;
        int first = checked((int)Num(reference["first_line"])!.Value), last = checked((int)Num(reference["last_line"])!.Value);
        string state = "current";
        if (Flag(reference["withdrawn"])) state = "withdrawn";
        else if (Str(reference["artifact"]) == "source")
        {
            string? current = Str(snapshot.Files[path]);
            if (current != digest)
            {
                string? archived = null;
                if (current != null && ranges)
                {
                    Bind(cmd, """
                        SELECT range_sha256 FROM review_threat_model_source_ranges WHERE repository_id=$p0 AND file_sha256=$p1
                        AND first_line=CAST($p2 AS INTEGER) AND last_line=CAST($p3 AS INTEGER)
                        """, snapshot.RepositoryId, digest, IntegerText(reference["first_line"]), IntegerText(reference["last_line"]));
                    archived = cmd.ExecuteScalar() as string;
                }
                if (archived != null && archived == sources.RangeDigest(path, first, last)) evidence["range_sha256"] = archived;
                else
                {
                    evidence["current_sha256"] = current;
                    state = current == null ? "missing" : "changed";
                }
            }
        }
        else
        {
            if (ModelDeploymentArtifact(cmd, snapshot.RepositoryId, digest) is not {} bytes || Sha256(bytes) != digest) state = "unavailable";
            else
            {
                string[] lines = SourceLines(ChangedSnapshot.Utf8.GetString(bytes));
                if (last > lines.Length) state = "unavailable";
                else
                {
                    string excerpt = string.Join('\n', lines.AsSpan(first - 1, last - first + 1).ToArray());
                    if (Encoding.UTF8.GetByteCount(excerpt) <= 4096) evidence["excerpt"] = excerpt;
                }
            }
        }
        evidence["availability"] = state;
        return evidence;
    }
}
