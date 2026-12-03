using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class LocalReviewState
    {
        internal ulong Sequence;
        internal HashSet<string>? OperationKeys;
        private sealed class Attempt(ulong generation, string id, string snapshot, JsonObject binding, string owner)
        {
            internal readonly ulong Generation = generation;
            internal readonly string Id = id, Snapshot = snapshot, Owner = owner;
            internal readonly JsonObject Binding = binding;
            internal ulong OriginGeneration = generation;
            internal string Status = "running";
            internal readonly JsonArray Plans = [];
            internal readonly JsonArray ModelCheckpoints = [];
            internal string? ModelParentAttempt;
            internal string? ReportDigest;
            internal readonly Dictionary<string, string> Reusable = new(StringComparer.Ordinal);
            internal readonly Dictionary<string, string[]> Premises = new(StringComparer.Ordinal);
            internal ulong ClosedAt;
            internal readonly SortedSet<string> Admissions = new(StringComparer.Ordinal);
            internal JsonObject History()
            {
                var result = new JsonObject { ["generation"] = Generation, ["attempt_id"] = Id, ["snapshot_id"] = Snapshot,
                    ["binding"] = Copy(Binding), ["status"] = Status, ["admissions"] = ScanReport.Strings(Admissions) };
                if (ModelCheckpoints.Count > 0) result["model_checkpoints"] = Copy(ModelCheckpoints);
                return result;
            }
        }
        private sealed class StreamState(string repository, string name)
        {
            internal readonly string Repository = repository, Name = name;
            internal readonly List<Attempt> Attempts = [];
            internal JsonNode? Sharing;
            internal readonly SortedDictionary<string, JsonObject> Pending = new(StringComparer.Ordinal), Facts = new(StringComparer.Ordinal), Assignments = new(StringComparer.Ordinal);
            internal readonly Dictionary<string, SortedSet<string>> FactReviews = new(StringComparer.Ordinal);
            internal Attempt Current => Attempts[^1];
            internal readonly Dictionary<string, SortedSet<string>> Heads = new(StringComparer.Ordinal);
            internal readonly JsonObject Decisions = [], Lineage = [], Provenance = [];
            internal readonly HashSet<string> Superseded = new(StringComparer.Ordinal);
            internal readonly HashSet<string> DecisionScopes = new(StringComparer.Ordinal);
        }
        private readonly Dictionary<string, StreamState> streams = new(StringComparer.Ordinal);

        private static string String(JsonNode node, string field) => Str(node[field]) ?? throw new InvalidDataException($"Missing journal field {field}");
        private static ulong Number(JsonNode node, string field) => Num(node[field]) ?? throw new InvalidDataException($"Missing journal count {field}");
        private static JsonObject Object(JsonNode node, string field) => node[field] as JsonObject ?? throw new InvalidDataException($"Missing journal object {field}");
        private static string Subject(JsonNode identity, JsonNode? context, JsonNode? deployment) => deployment == null
            ? IdentityHash("mehscanStateSubject/v1", new JsonArray(Copy(identity["subject_key"]), Copy(context)))
            : IdentityHash("mehscanStateSubject/v2", new JsonArray(Copy(identity["subject_key"]), Copy(context), Copy(deployment)));

        private static string ScopedDecision(string id, JsonNode? deployment) => deployment == null ? id :
            IdentityHash("mehscanScopedDecision/v1", new JsonArray((JsonNode)id, Copy(deployment)));

        internal bool IsOwned(string key, JsonObject command, JsonObject result)
        {
            if (!streams.TryGetValue(key, out var stream) || stream.Current.Status != "running") return false;
            return Str(command["kind"]) == "claim" ? result["owner"] != null && Str(command["attempt_id"]) == stream.Current.Id :
                Number(command, "generation") == stream.Current.Generation && Str(command["owner"]) == stream.Current.Owner;
        }

        internal JsonObject Apply(JsonObject cmd)
        {
            string kind = String(cmd, "kind");
            string[] allowed = kind switch
            {
                "plan" => ["kind","key","generation","owner","expected_plan_id","plan","work_package","deployment"],
                "claim" => ["kind","repository_key","stream","binding","attempt_id","expected_generation","retry","audit_parent","continuation_policy","routed_source_generation","parent_model_owner"],
                "record" => ["kind","key","generation","owner","records","supersessions","provenance","work_package","assignment","deployment"],
                "reuse" => ["kind","key","generation","owner","batch","previous_generation","previous_attempt","decision_ids","work_package"],
                "allocate" => ["kind","key","generation","owner","assignment","worker","reserve_calls","work_package","deployment"],
                "release" => ["kind","key","generation","owner","assignment"],
                "pending" => ["kind","key","generation","owner","inventory_input_fingerprint","draft"],
                "pending_batch" => ["kind","key","generation","owner","inventory_input_fingerprint","drafts"],
                "fact" => ["kind","key","generation","owner","inventory_input_fingerprint","question_id","answer","evidence"],
                "model_checkpoint" => ["kind","key","generation","owner","inventory_input_fingerprint","model","deployment"],
                "end" => ["kind","key","generation","owner","status","inventory_input_fingerprint","findings_sha256","deployment"],
                _ => throw new InvalidDataException($"Unsupported journal operation {kind}")
            };
            Require(cmd.All(p => allowed.Contains(p.Key, StringComparer.Ordinal)), "Unknown field in journal command");
            if (kind == "claim") return Claim(cmd);
            string key = String(cmd, "key");
            if (!streams.TryGetValue(key, out var stream)) throw new InvalidDataException("Unknown state stream");
            var current = stream.Current;
            Require(current.Status == "running" && current.Generation == Number(cmd, "generation") && current.Owner == String(cmd, "owner"),
                "A stale generation, wrong owner or terminal attempt cannot update state");
            if (kind is "plan" or "record" or "allocate" or "end" or "model_checkpoint")
                Require(JsonNode.DeepEquals(cmd["deployment"], current.Binding["deployment"]), "Command deployment differs from the owned generation");
            if (kind == "plan") return Plan(cmd, stream);
            if (kind is "allocate" or "release") return AssignmentCommand(stream, cmd);
            if (kind is "pending" or "pending_batch" or "fact") return AddPending(stream, cmd);
            if (kind == "reuse") return Reuse(stream, cmd);
            if (kind == "record") return Record(cmd, stream);
            if (kind == "model_checkpoint")
            {
                var checkpoint = ValidateModelCheckpoint(cmd, stream);
                current.ModelCheckpoints.Add(Copy(checkpoint));
                return new() { ["status"] = "checkpointed", ["generation"] = current.Generation, ["threat_model"] = Copy(checkpoint) };
            }
            string status = String(cmd, "status");
            Require(status is "finished" or "cancelled" or "incomplete", "Invalid terminal review state");
            Require(cmd["inventory_input_fingerprint"] == null || JsonNode.DeepEquals(cmd["inventory_input_fingerprint"], current.Binding["inventory_input_fingerprint"]),
                "Inventory differs from the claimed generation");
            current.Status = status;
            current.ReportDigest = Str(cmd["findings_sha256"]);
            current.ClosedAt = Sequence + 1;
            var result = new JsonObject { ["status"] = status, ["generation"] = current.Generation };
            if (current.ModelCheckpoints.Count > 0) result["threat_model"] = Copy(current.ModelCheckpoints[^1]);
            if (current.Binding["deployment"] != null) result["deployment"] = Copy(current.Binding["deployment"]);
            return result;
        }

        private JsonObject Claim(JsonObject cmd)
        {
            string repository = String(cmd, "repository_key"), name = String(cmd, "stream"), id = String(cmd, "attempt_id");
            string key = StateStreamKey(repository, name);
            Reporting.ProjectReceipt.ValidateLabel(id, "attempt ID");
            var binding = Object(cmd, "binding");
            if (Str(binding["coordination_key"]) is { } coordinator) Reporting.ProjectReceipt.ValidateLabel(coordinator, "coordination key");
            if (Str(binding["deployment"]) is { } deployment) Reporting.ProjectReceipt.ValidateLabel(deployment, "deployment");
            Require(Str(binding["repository"]?["repository_key"]) == repository && Str(binding["assessment_context"]?["kind"]) == "source_only", "Invalid native source-only state binding");
            if (!streams.TryGetValue(key, out var stream)) streams[key] = stream = new(repository, name);
            string snapshot = IdentityHash("mehscanStateSnapshot/v1", binding);
            ulong generation = (ulong)stream.Attempts.Count;
            Require(generation == Number(cmd, "expected_generation"), $"Generation changed. Current generation is {generation}");
            var inherited = AuditPlan(stream, cmd, snapshot);
            if (generation > 0 && stream.Current.Snapshot == snapshot && !Flag(cmd["retry"]) && stream.Current.Status is "running" or "finished")
                return new() { ["status"] = "coalesced", ["stream_key"] = key, ["generation"] = generation, ["snapshot_id"] = snapshot };
            Require(stream.Attempts.All(a => a.Id != id), "Attempt IDs are immutable");
            generation++;
            string owner = IdentityHash("mehscanStateOwner/v1", new JsonArray((JsonNode)key, (JsonNode)generation, (JsonNode)id, (JsonNode)snapshot, (JsonNode)(Sequence + 1)));
            var attempt = new Attempt(generation, id, snapshot, binding, owner);
            if (inherited != null) attempt.OriginGeneration = stream.Current.OriginGeneration;
            if (Str(cmd["continuation_policy"]) == "comprehensive") attempt.ModelParentAttempt = stream.Current.Id;
            if (Str(cmd["parent_model_owner"]) is {} modelOwner)
            {
                Require(stream.Attempts.Count > 0 && stream.Current.Owner == modelOwner && stream.Current.Status == "running" &&
                    stream.Current.ModelCheckpoints.Count > 0 &&
                    JsonNode.DeepEquals(stream.Current.Binding["deployment"], binding["deployment"]) &&
                    JsonNode.DeepEquals(stream.Current.Binding["source_fingerprint"], binding["source_fingerprint"]) &&
                    JsonNode.DeepEquals(stream.Current.Binding["repository"], binding["repository"]), "Model handoff differs from its owned source generation");
                foreach (var checkpoint in stream.Current.ModelCheckpoints) attempt.ModelCheckpoints.Add(Copy(checkpoint));
            }
            stream.Attempts.Add(attempt);
            var result = new JsonObject { ["status"] = "claimed", ["stream_key"] = key, ["generation"] = generation, ["snapshot_id"] = snapshot, ["owner"] = owner };
            if (inherited != null)
            {
                Plan(new() { ["key"] = key, ["generation"] = generation, ["plan"] = inherited }, stream);
                result["audit_parent"] = Copy(cmd["audit_parent"]);
                if (cmd["continuation_policy"] != null) result["continuation_policy"] = Copy(cmd["continuation_policy"]);
            }
            if (attempt.ModelCheckpoints.Count > 0) result["threat_model"] = Copy(attempt.ModelCheckpoints[^1]);
            if (binding["deployment"] != null) result["deployment"] = Copy(binding["deployment"]);
            return result;
        }

        private static JsonObject Record(JsonObject cmd, StreamState stream)
        {
            Require(cmd["records"] is JsonArray decisions && decisions.All(item => item is JsonObject) &&
                cmd["supersessions"] is JsonArray links && links.All(item => item is JsonObject) && cmd["provenance"] is JsonObject, "Invalid record command");
            var attempt = stream.Current;
            var binding = attempt.Binding;
            var deployment = binding["deployment"];
            if (cmd["work_package"] != null) ValidatePackage(stream, cmd);
            else CheckSharing(stream, null);
            Require(cmd["work_package"] != null || attempt.Plans.Count == 0 || attempt.Plans[^1]!["plan"]!["runtime"] == null, "Runtime-bound review requires its exact work package");
            var incoming = new SortedDictionary<string, JsonObject>(StringComparer.Ordinal);
            foreach (var record in Objects(cmd["records"]))
            {
                string id = String(record, "decision_id"), review = String(Object(record, "response"), "review_id");
                Require(new[] { "repository", "assessment_context", "source_fingerprint", "inventory_input_fingerprint" }.All(k => JsonNode.DeepEquals(record[k], binding[k])) &&
                    record["identity"] != null && JsonNode.DeepEquals(record["identity"], binding["subjects"]?[review]), "Decision differs from the active source or inventory");
                Require(incoming.TryAdd(id, record) && (stream.Decisions[id] == null || JsonNode.DeepEquals(stream.Decisions[id], record)), "Conflicting or duplicate immutable decision");
            }
            var assignment = CompleteAssignment(stream, cmd);
            var replaced = new HashSet<string>(StringComparer.Ordinal);
            foreach (var link in Objects(cmd["supersessions"]))
            {
                string id = String(link, "decision_id"), reason = String(link, "reason");
                if (!incoming.TryGetValue(id, out var child)) throw new InvalidDataException("Supersession child must belong to incoming run");
                string subject = Subject(child["identity"]!, binding["assessment_context"], deployment);
                var parents = Words(link, "parents").ToArray();
                Require(reason.Trim().Length != 0 && Encoding.UTF8.GetByteCount(reason) <= 4096 && parents.Length != 0 && !parents.Contains(id) &&
                    parents.Distinct().Count() == parents.Length && stream.Heads.TryGetValue(subject, out var heads) && heads.SetEquals(parents) &&
                    !stream.DecisionScopes.Contains(ScopedDecision(id, deployment)) && replaced.Add(subject), "Supersession requires all current heads of the same subject and a new decision");
                stream.Heads.Remove(subject);
                stream.Superseded.UnionWith(parents.Select(parent => ScopedDecision(parent, deployment)));
                var lineage = link.DeepClone().AsObject();
                if (deployment != null) lineage["deployment"] = Copy(deployment);
                stream.Lineage.Add(ScopedDecision(id, deployment), lineage);
            }
            foreach (var (id, record) in incoming)
            {
                string subject = Subject(record["identity"]!, binding["assessment_context"], deployment);
                string scoped = ScopedDecision(id, deployment);
                if (!stream.Superseded.Contains(scoped))
                {
                    if (!stream.Heads.TryGetValue(subject, out var heads)) stream.Heads[subject] = heads = new(StringComparer.Ordinal);
                    heads.Add(id);
                }
                stream.DecisionScopes.Add(scoped);
                if (!stream.Decisions.ContainsKey(id)) stream.Decisions.Add(id, Copy(record));
                attempt.Admissions.Add(id);
            }
            string generation = attempt.Generation.ToString(CultureInfo.InvariantCulture);
            stream.Provenance[generation] ??= new JsonArray();
            var provenance = Object(cmd, "provenance").DeepClone().AsObject();
            if (cmd["work_package"]?["payload"] is {} payload)
            {
                var context = payload["knowledge"];
                var revisions = new SortedDictionary<string, JsonNode?>(ChangedSnapshot.PathOrder);
                if (context?["sharing"] is {} sharing)
                {
                    stream.Sharing = Copy(sharing);
                    provenance["sharing"] = Copy(sharing);
                }
                bool eligible = Reusable(payload) && payload["pending_questions"] is JsonArray { Count: 0 } && payload["evidence_updates"] is JsonArray { Count: 0 };
                foreach (var (decision, record) in incoming)
                {
                    string review = String(record["response"]!, "review_id");
                    if (eligible && Settled(record)) attempt.Reusable[decision] = String(payload, "plan_id");
                    attempt.Premises[decision] = PackagePremises(context, review);
                    if (context?["by_review"]?[review] is JsonArray { Count: > 0 } knowledgeLinks) revisions[review] = Copy(knowledgeLinks);
                    foreach (var fact in Objects(payload["evidence_updates"]))
                    {
                        var origin = stream.Pending[String(fact, "question_id")]["origin"]!;
                        if (Str(origin["decision_id"]) is not {} prior || Str(stream.Decisions[prior]!["response"]!["review_id"]) != review) continue;
                        string id = String(fact, "fact_id");
                        if (!stream.FactReviews.TryGetValue(id, out var reviews)) stream.FactReviews[id] = reviews = new(StringComparer.Ordinal);
                        reviews.Add(decision);
                    }
                }
                if (revisions.Count > 0) provenance["knowledge_revisions"] = new JsonObject(revisions);
            }
            if (assignment != null) provenance["assignment"] = assignment;
            stream.Provenance[generation]!.AsArray().Add((JsonNode)provenance);
            return new() { ["status"] = "recorded", ["generation"] = attempt.Generation, ["decision_ids"] = ScanReport.Strings(incoming.Keys) };
        }

        internal JsonArray CurrentRecords(string key, bool singleton)
        {
            if (!streams.TryGetValue(key, out var stream)) throw new InvalidDataException("Unknown state stream");
            return new JsonArray(stream.Heads.OrderBy(p => p.Key, StringComparer.Ordinal)
                .Where(p => !singleton || p.Value.Count == 1).SelectMany(p => p.Value)
                .Where(stream.Current.Admissions.Contains).Select(id => Copy(stream.Decisions[id])).ToArray());
        }

        internal JsonObject Admission(string key, ulong generation, LocalSnapshot snapshot, bool includeReviewDependencies = false)
        {
            if (!streams.TryGetValue(key, out var stream)) throw new InvalidDataException("Unknown state stream");
            var attempt = stream.Current;
            Require(attempt.Generation == generation && JsonNode.DeepEquals(attempt.Binding["repository"], snapshot.Repository) &&
                Str(attempt.Binding["source_fingerprint"]) == snapshot.Source && Str(attempt.Binding["inventory_input_fingerprint"]) == snapshot.Inventory,
                "Memory admission does not match the current generation and inventory");
            Require(attempt.Status is "finished" or "incomplete", "Memory retention requires a finished or incomplete attempt");
            var result = new JsonObject { ["generation"] = generation, ["attempt"] = attempt.Id, ["status"] = attempt.Status, ["records"] = CurrentRecords(key, true),
                ["sharing"] = Copy(stream.Sharing), ["close_sequence"] = attempt.ClosedAt, ["findings_sha256"] = attempt.ReportDigest };
            if (attempt.Binding["deployment"] != null) result["deployment"] = Copy(attempt.Binding["deployment"]);
            if (includeReviewDependencies)
            {
                var pending = PendingEvidence(stream).Select(item => Str(item.Question["origin"]?["decision_id"])).OfType<string>()
                    .ToHashSet(StringComparer.Ordinal);
                var dependencies = new JsonObject();
                foreach (var record in Objects(result["records"]))
                {
                    string id = String(record, "decision_id");
                    dependencies[id] = new JsonObject
                    {
                        ["settled"] = Settled(record) && !pending.Contains(id),
                        ["premises"] = attempt.Premises.TryGetValue(id, out var premises) ? JsonStrings(premises) : null
                    };
                }
                result["review_dependencies"] = dependencies;
            }
            return result;
        }

        internal JsonObject View(string key, bool history)
        {
            if (!streams.TryGetValue(key, out var stream)) throw new InvalidDataException("Unknown state stream");
            var current = stream.Current;
            var subjects = new SortedDictionary<string, JsonObject>(StringComparer.Ordinal);
            foreach (var (_, identity) in Object(current.Binding, "subjects"))
            {
                string subject = Subject(identity!, current.Binding["assessment_context"], current.Binding["deployment"]);
                var heads = stream.Heads.GetValueOrDefault(subject);
                string[] admitted = heads?.Where(current.Admissions.Contains).ToArray() ?? [];
                string[] historical = heads?.Except(current.Admissions).ToArray() ?? [];
                string status = admitted.Length == 0 ? "unassessed" : historical.Length > 0 ? "awaiting_supersession" : admitted.Length > 1 ? "conflict" : "recorded";
                subjects[subject] = new() { ["subject_key"] = Copy(identity!["subject_key"]), ["occurrence_key"] = Copy(identity["occurrence_key"]), ["state"] = status,
                    ["decision"] = status == "recorded" ? Copy(stream.Decisions[admitted[0]]!["response"]!["decision"]) : null,
                    ["current_decision_ids"] = ScanReport.Strings(admitted), ["historical_decision_ids"] = ScanReport.Strings(historical) };
            }
            var result = new JsonObject { ["schema_version"] = "1", ["sequence"] = Sequence, ["repository_key"] = stream.Repository, ["stream"] = stream.Name,
                ["generation"] = current.Generation, ["snapshot_id"] = current.Snapshot, ["attempt_id"] = current.Id, ["attempt_status"] = current.Status,
                ["subjects"] = MapObjects(subjects.Values), ["historical_only_subjects"] = MapObjects(stream.Heads.Where(p => !subjects.ContainsKey(p.Key)).OrderBy(p => p.Key, StringComparer.Ordinal)
                    .Select(p => new JsonObject { ["state_subject_key"] = p.Key, ["decision_ids"] = ScanReport.Strings(p.Value) })), ["alert_disposition"] = "not_established",
                ["completion"] = new JsonObject { ["status"] = "not_planned", ["review_work_complete"] = false, ["accounting_complete"] = false, ["security_resolution"] = "not_established" },
                ["pending_questions"] = PendingView(stream) };
            if (current.Plans.Count > 0) result["completion"] = CompletionView(current.Plans[^1]!, current.Binding, subjects);
            var completion = result["completion"]!;
            bool modeledSettled = true;
            if (current.ModelCheckpoints.Count > 0)
            {
                var checkpoint = current.ModelCheckpoints[^1]!;
                result["threat_model"] = Copy(checkpoint);
                bool nativeComplete = Flag(completion["review_work_complete"]);
                modeledSettled = Str(checkpoint["state"]) == "finished" && !Words(checkpoint, "pending_check_ids").Any();
                completion["modeled_review_complete"] = modeledSettled;
                completion["overall_review_work_complete"] = nativeComplete && modeledSettled;
                completion["overall_status"] = modeledSettled ? Copy(completion["status"]) : "incomplete";
            }
            completion["verification_complete"] = Flag(completion["review_work_complete"]) && modeledSettled &&
                !Words(completion, "pending_review_ids").Any() && !Objects(completion["pending_changed_effects"]).Any() &&
                !Objects(result["pending_questions"]).Any() &&
                completion["deferred_review_ids"] is not JsonObject { Count: > 0 };
            if (current.Binding["deployment"] != null) result["deployment"] = Copy(current.Binding["deployment"]);
            if (stream.Assignments.Count > 0) result["assignments"] = AssignmentView(stream, history);
            if (history)
            {
                result["attempts"] = MapObjects(stream.Attempts.Select(a => a.History()));
                result["decisions"] = Copy(stream.Decisions);
                result["supersessions"] = Copy(stream.Lineage);
                result["admission_provenance"] = Copy(stream.Provenance);
                result["completion_plans"] = new JsonObject(stream.Attempts.Where(a => a.Plans.Count > 0).Select(a =>
                    KeyValuePair.Create(a.Generation.ToString(CultureInfo.InvariantCulture), Copy(a.Plans))));
                result["pending_history"] = new JsonObject(stream.Pending.Select(p => KeyValuePair.Create(p.Key, Copy(p.Value))));
                result["fact_history"] = new JsonObject(stream.Facts.Select(p => KeyValuePair.Create(p.Key, Copy(p.Value))));
                result["fact_review_admissions"] = new JsonObject(stream.FactReviews.Select(p => KeyValuePair.Create(p.Key, (JsonNode?)JsonStrings(p.Value))));
            }
            return result;
        }
    }
}
