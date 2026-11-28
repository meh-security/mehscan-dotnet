using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        internal JsonObject Observation(string id, JsonObject anchor)
        {
            string path = EvidencePath(anchor), symbol = GroupSymbol(anchor), kind = V(anchor, "kind");
            bool marker = Tagged(anchor, "review-admission-marker");
            var items = marker ? [anchor] : groups[(path, symbol)].Where(e => e == anchor || LocalContext(anchor, e))
                .OrderBy(e => Num(e["location"]!["start"]!["byte_offset"])).ThenBy(e => V(e, "rule_id"), ChangedSnapshot.PathOrder).ToArray();
            bool cut = false;
            var facts = new List<JsonObject> { SourceFact("source_context", symbol, anchor["location"]!, items.Min(Start), items.Max(End), null,
                "mehscan bounded observation-review source 1", ref cut) };
            AddFrameworks(facts, [path]);
            if (V(anchor, "rule_id") == "csharp-razor-html-raw-output" && anchor["captures"]?["html"] != null)
                cut |= storedModel.Value.AddFacts(anchor, System.Text.Encoding.UTF8.GetString(sources[path].Bytes), facts);
            if (items.Length > 100)
            {
                var retained = items.Where(e => e != anchor).Take(99).Append(anchor).ToHashSet();
                items = items.Where(retained.Contains).ToArray();
            }

            input.Profile?.Finish("observation_pre_origin");
            var origin = DecisionOrigin(anchor, items);
            input.Profile?.Finish("observation_origin");
            var invariant = OperationInvariant(anchor);
            string title = Str(invariant?["title"]) ?? Str(origin?.Policy["title"]) ??
                $"Review non-path {string.Join("/", Sorted(Words(anchor, "cwe_candidates")))} observation for {Capability(anchor).ToLowerInvariant()}";
            string question = Str(invariant?["security_question"]) ?? Str(origin?.Policy["security_question"]) ??
                (V(anchor, "capability") == "resource_access" && Words(anchor, "cwe_candidates").Contains("CWE-639") ?
                "Does this resource selection allow a protected read, disclosure or action beyond the caller's intended authority? Establish the actual effect and applicable policy; a selected key or observable response difference alone is not a bypass." :
                $"Does the supplied context establish a concrete weakness involving {string.Join(", ", Sorted(items.Select(Capability)))}, rather than only the observed syntax or API boundary?");
            var semantics = new List<string> { "This is a bounded observation neighborhood, not a deterministic source-to-sink relationship or vulnerability verdict." };
            var tags = Sorted(items.Where(e => Words(e, "tags").Any()).Select(e => $"{e["rule_id"]}: {string.Join(", ", Words(e, "tags"))}"));
            if (tags.Length > 0) semantics.Add($"Observed rule semantics: {string.Join("; ", tags)}.");
            if (kind == "sensitive_operation") semantics.Add("A sensitive operation or boundary is present, but unsafe syntax or API presence alone does not establish a violated invariant, attacker reachability, or security impact.");
            if (marker) semantics.Add("This review-admission marker establishes the boundary and effect named by its tags. It requires review of the named invariant but does not establish that the invariant is violated.");
            if (kind == "security_configuration" && V(anchor, "rule_id") != "csharp-minimal-anonymous-state-change-review")
                semantics.Add("Repository configuration evidence does not prove the effective deployed value or which application, framework, proxy, gateway, ingress, mesh, or platform layer owns it.");
            var basis = new JsonObject { ["relationship"] = Str(invariant?["relationship"]) ?? Str(origin?.Policy["relationship"]) ?? "bounded_non_path_observation",
                ["security_question"] = question, ["observations"] = MapObjects(items.DistinctBy(e => V(e, "rule_id")).Select(Basis)), ["deterministic_facts"] = ScanReport.Strings(semantics) };
            AddGuidance(basis, items);
            var established = items.Select(e => $"Observed {DebugLabel(V(e, "kind"))} rule {e["rule_id"]} for {Capability(e)} at {EvidencePath(e)}:{Start(e)}; this observation alone does not establish a source-to-sink relationship.").ToList();
            if (marker) established.Add($"The bounded classifier recorded `{CaptureText(anchor, "operation") ?? "unknown operation"}` as a candidate operation with a `{CaptureText(anchor, "effect") ?? "mutation"}` text hint for `{Words(anchor, "tags").FirstOrDefault(t => t.StartsWith("review-invariant:"))?[17..] ?? "security"}` review. Verify the registered boundary and executable effect; names, documentation and this marker do not establish a mutation or missing control.");
            if (origin != null) established.Add(origin.Fact);
            var open = new List<string>(); var missing = new List<string>();
            if (origin is { Constrained: false }) { open.Add(origin.Question); missing.Add(origin.Question); }
            else if (kind == "sink") open.Add(items.Any(e => V(e, "kind") == "source") ?
                "Does the supplied source influence the security-sensitive sink input? The deterministic engine did not admit a path." : "What is the exact origin of the security-sensitive sink input?");
            if (kind == "security_configuration")
            {
                if (Tagged(anchor, "recommendation:fix-application"))
                {
                    const string check = "Is there exact later application configuration that supersedes the explicitly weak application-owned setting? Do not assume a proxy or gateway overrides password, lockout, session-cookie, or HttpOnly semantics.";
                    open.Add(check); missing.Add(check);
                }
                else open.Add("What is the effective runtime or deployed control value at the authoritative layer?");
            }
            if (kind == "sensitive_operation") open.Add("Does the observed sensitive operation establish a concrete weakness in this context?");
            if (open.Count == 0) open.Add("Does this bounded observation establish a concrete security issue?");
            string? lookup = missing.SelectMany(q => q.Split('`').Where((_, i) => i % 2 == 1)).FirstOrDefault(Identifier) ??
                items.SelectMany(e => (e["captures"] as JsonObject ?? []).Select(p => V(p.Value!, "text").Trim().TrimStart('@', '$'))).FirstOrDefault(Identifier);
            var result = MakeReview(id, path, basis, established, missing.ToArray(), facts, open.ToArray(), cut, items[0], lookup);
            result["title"] = title;
            result["anchor_evidence_ids"] = new JsonArray(Copy(anchor["id"]));
            result["evidence"] = MapObjects(items.Select(e => (JsonObject)e.DeepClone()));
            var review = Normalize(result, "ObservationReview");
            input.Profile?.Finish("observation_post_origin");
            if (input.Profile != null) input.Profile.Observations++;
            return review;
        }

        private static bool Identifier(string s) => s.Length > 0 && (char.IsAsciiLetter(s[0]) || s[0] == '_') &&
            s.All(c => char.IsAsciiLetterOrDigit(c) || c == '_') && s is not ("this" or "self" or "req" or "request" or "ctx" or "context");

        private static bool LocalContext(JsonObject anchor, JsonObject e)
        {
            if (Words(e, "related_evidence").Contains(V(anchor, "id")) || Words(anchor, "related_evidence").Contains(V(e, "id"))) return !ReviewBoundary(e);
            return V(e, "kind") is "source" or "entrypoint" or "guard" or "sanitizer" or "validation" or "literal" or "resource" &&
                Start(e) <= End(anchor) + 8 && Start(anchor) <= End(e) + 8;
        }

        private static JsonNode? OperationInvariant(JsonObject e)
        {
            string? family = Words(e, "tags").FirstOrDefault(t => t.StartsWith("review-invariant:", StringComparison.Ordinal)) switch
            {
                "review-invariant:authoritative-value-binding" => "AuthoritativeValue",
                "review-invariant:state-transition-enforcement" => "StateTransition",
                "review-invariant:shared-state-limit-enforcement" => "SharedStateLimit",
                "review-invariant:action-resource-authorization" => "Authorization",
                _ when Words(e, "cwe_candidates").Contains("CWE-862") && Words(e, "tags").Any(t => t is "allow-anonymous" or "needs-verification" or "verify-public-intent-and-operation-authorization" or "verify-field-authority") => "Authorization",
                "review-invariant:credential-lifecycle" => "CredentialLifecycle",
                _ when Tagged(e, "mass-assignment") && Words(e, "cwe_candidates").Contains("CWE-915") => "ObjectBinding",
                _ => null
            };
            return family == null ? null : Questions.Value["invariants"]?[family];
        }
    }
}
