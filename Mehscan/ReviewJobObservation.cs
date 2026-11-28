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
            bool auxiliary = AddFrameworks(facts, [path]);
            auxiliary |= AddVueDomFacts(facts, anchor);
            auxiliary |= input.Files[path].Language == AstGrep.Language.Csharp && csharpNames.Value.Enrich(facts, items, null);
            if (JavaScriptAnalysis.Supports(input.Files[path].Language)) auxiliary |= javaScriptNames.Value.Enrich(facts, items, null);
            if (V(anchor, "rule_id") == "csharp-razor-html-raw-output" && anchor["captures"]?["html"] != null)
                auxiliary |= storedModel.Value.AddFacts(anchor, System.Text.Encoding.UTF8.GetString(sources[path].Bytes), facts);
            auxiliary |= items.Length > 100;
            items = [anchor, .. items.Where(e => e != anchor).Take(99)];

            input.Profile?.Finish("observation_pre_origin");
            var origin = DecisionOrigin(anchor, items);
            input.Profile?.Finish("observation_origin");
            var invariant = items.Select(OperationInvariant).FirstOrDefault(v => v != null);
            string title = Str(invariant?["title"]) ?? origin?.Title ??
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
            string rule = V(anchor, "rule_id");
            string? cookieOmission = CookieOmission(rule);
            if (cookieOmission != null)
                established.Add($"The application source explicitly emits an authentication cookie without the {cookieOmission} attribute. No authoritative deployed rewrite that adds this attribute is supplied; a possible external rewrite changes deployment exposure or remediation ownership, not the source-level omission.");
            string? knownOrigin = origin is { Constrained: false } ? RequestOrigin(facts, origin) : null;
            if (origin != null) established.Add(knownOrigin ?? origin.Fact);
            string excerpt = V(facts[0], "excerpt");
            string? policy = rule switch
            {
                "csharp-identity-weak-lockout-policy" when excerpt.Contains("options.Lockout.AllowedForNewUsers = false") =>
                    "The supplied C# application configuration explicitly establishes that account lockout is disabled for new users; no later application-owned override is supplied in the review facts.",
                "csharp-identity-weak-password-policy" when excerpt.Contains("options.Password.RequiredLength = 2") && excerpt.Contains("options.Password.RequireDigit = false") &&
                    excerpt.Contains("options.Password.RequireNonAlphanumeric = false") =>
                    "The supplied C# application configuration explicitly establishes a two-character minimum password while disabling digit and symbol requirements; no executable stronger application-owned validator is supplied.",
                "csharp-session-cookie-policy-risk" when excerpt.Contains("options.Cookie.HttpOnly = false") =>
                    "The supplied C# application configuration explicitly establishes HttpOnly=false for the session cookie. Unknown Secure or SameSite defaults do not disprove this separate application-owned cookie weakness.",
                _ => null
            };
            if (policy != null) established.Add(policy);
            if (Tagged(anchor, "review-invariant:authoritative-value-binding"))
            {
                string qualifier = CaptureText(anchor, "financial_resource") is {} financial ? " for resource " + financial : "";
                established.Add($"The bounded Next.js classifier established that request-body field `{CaptureText(anchor, "request_field") ?? "unknown request field"}` supplies expression `{CaptureText(anchor, "supplied_value") ?? "unknown value"}` to financial effect field `{CaptureText(anchor, "effect_field") ?? "financial value"}`{qualifier} at {path}:{Start(anchor)}. This is an explicit value relationship, not a claim about arbitrary dataflow; a separate authoritative value protects it only if supplied facts show comparison, rejection, and use for this exact effect.");
            }
            if (Tagged(anchor, "review-invariant:shared-state-limit-enforcement"))
                established.Add($"The bounded Next.js classifier established a read-check-derive-write sequence for resource `{CaptureText(anchor, "state_resource") ?? "unknown resource"}`: loaded value `{CaptureText(anchor, "current_value") ?? "unknown current value"}`, caller-requested delta `{CaptureText(anchor, "requested_delta") ?? "unknown requested delta"}`, and derived value `{CaptureText(anchor, "derived_value") ?? "unknown derived value"}` reach the persisted effect at {path}:{Start(anchor)}. The supplied local limit check is established separately; database atomicity remains unresolved until exact adapter semantics are supplied.");
            if (Tagged(anchor, "review-invariant:state-transition-enforcement") && CaptureText(anchor, "request_field") is {} field &&
                CaptureText(anchor, "next_state") is {} next && CaptureText(anchor, "state_resource") is {} resource)
                established.Add($"The bounded {(rule.StartsWith("csharp-", StringComparison.Ordinal) ? "ASP.NET Core" : "Next.js")} classifier established that request field `{field}` supplies next-state expression `{next}` to the state-changing operation for resource `{resource}` at {path}:{Start(anchor)}. This establishes the exact operation relationship; it does not prove which current-to-next transitions policy allows.");
            var open = new List<string>(); var missing = new List<string>();
            if (kind == "sink" && V(anchor, "capability") == "outbound_network_request" && Str(anchor["context"]?["runtime_environment"]) == "browser")
            {
                const string check = "This request executes in browser-only code. Can attacker-controlled input redirect it to an unintended origin, leak credentials or data, or bypass an intended client trust boundary? Do not classify it as server-side SSRF unless separate evidence shows server execution.";
                open.Add(check);
                if (knownOrigin == null) missing.Add(check);
            }
            else if (origin is { Constrained: false } && knownOrigin == null) { open.Add(origin.Question); missing.Add(origin.Question); }
            else if (kind == "sink") open.Add(items.Any(e => V(e, "kind") == "source") ?
                "Does the supplied source influence the security-sensitive sink input? The deterministic engine did not admit a path." : "What is the exact origin of the security-sensitive sink input?");
            if (origin == null && DynamicHtmlOperand(anchor, facts))
                missing.Add($"Does the exact HTML output operand at {path}:{Start(anchor)} come from request-controlled or mutable stored content, and is that value protected for its browser output context? Inspect the producer and rendered binding or response callback before deciding.");
            if (kind == "security_configuration" && cookieOmission == null)
            {
                if (V(anchor, "capability") == "random_generation" && rule.EndsWith("insecure-security-randomness", StringComparison.Ordinal))
                {
                    const string check = "Does this generated value serve the captured security lifecycle role, and is `Math.random()` the effective generator rather than an exact later `crypto.randomBytes`, `randomUUID`, or Web Crypto replacement? This control is application-owned; proxy or gateway settings cannot make predictable application randomness cryptographically secure.";
                    open.Add(check); missing.Add(check);
                }
                else if (rule == "csharp-identity-weak-password-policy") open.Add("Does the executable password policy permit trivially short passwords, and is there any exact later application-owned validation that raises the effective minimum? Do not count a commented stronger regular expression.");
                else if (rule == "csharp-session-cookie-policy-risk") open.Add("What HttpOnly, Secure, and SameSite values are effective for this exact session cookie under the pinned framework version and deployed configuration? TLS termination alone does not set the browser-facing Secure attribute, and generic response headers do not replace cookie attributes.");
                else if (Tagged(anchor, "recommendation:fix-application"))
                {
                    const string check = "Is there exact later application configuration that supersedes the explicitly weak application-owned setting? Do not assume a proxy or gateway overrides password, lockout, session-cookie, or HttpOnly semantics.";
                    open.Add(check); if (policy == null) missing.Add(check);
                }
                else open.Add("What is the effective runtime or deployed control value at the authoritative layer?");
            }
            if (kind == "sensitive_operation") open.Add("Does the observed sensitive operation establish a concrete weakness in this context?");
            bool HasHelper(string name) => facts.Any(f => Str(f["symbol"]) == name &&
                Str(f["role"]) is "helper_definition_context" or "captured_definition_context" or "imported_member_definition_context");
            if (Tagged(anchor, "review-invariant:authoritative-value-binding") && CaptureText(anchor, "authority_helper") is {} authority && !HasHelper(authority))
            {
                string check = $"Does exact helper `{authority}` produce the applicable server-authoritative price, quote, order amount, or catalog value for this financial effect, and where is the caller-supplied value compared and rejected before persistence?";
                open.Add(check); missing.Add(check);
            }
            if (Tagged(anchor, "review-invariant:shared-state-limit-enforcement") && CaptureText(anchor, "persistence_helper") is {} persistence && !HasHelper(persistence))
            {
                string check = $"What database operation does exact helper `{persistence}` execute, and does it combine the limit predicate and state change in one conditional write, locked transaction, or other adapter-established atomic operation?";
                open.Add(check); missing.Add(check);
            }
            if (Tagged(anchor, "review-invariant:state-transition-enforcement") && CaptureText(anchor, "transition_helper") is {} helper)
            {
                string check = $"What exact current-to-next transitions does helper `{helper}` allow for this resource, and how does it reject a disallowed edge before persistence?";
                open.Add(check); missing.Add(check);
            }
            if (open.Count == 0 && cookieOmission == null) open.Add("Does this bounded observation establish a concrete security issue?");
            string? lookup = missing.SelectMany(q => q.Split('`').Where((_, i) => i % 2 == 1)).FirstOrDefault(Identifier) ??
                items.SelectMany(e => (e["captures"] as JsonObject ?? []).Select(p => V(p.Value!, "text").Trim().TrimStart('@', '$'))).FirstOrDefault(Identifier);
            var result = MakeReview(id, path, basis, established, missing.ToArray(), facts, open.ToArray(), cut, items[0], lookup, auxiliary);
            if (origin is { Constrained: true, Kind: "LdapFilter" or "LdapDistinguishedName" })
                result["decision_facts"]!["effective_controls"] = ScanReport.Strings([origin.Kind == "LdapFilter"
                    ? "A context-specific LDAP filter encoder applies to the exact dynamic operand before query construction."
                    : "A context-specific LDAP distinguished-name encoder applies to the exact dynamic operand before use."]);
            result["title"] = title;
            result["anchor_evidence_ids"] = new JsonArray(Copy(anchor["id"]));
            result["evidence"] = MapObjects(items.Select(e => (JsonObject)e.DeepClone()));
            var review = Normalize(result, "ObservationReview");
            input.Profile?.Finish("observation_post_origin");
            if (input.Profile != null) input.Profile.Observations++;
            return review;
        }

        private static string? CookieOmission(string rule)
        {
            if (rule.EndsWith("auth-cookie-missing-http-only", StringComparison.Ordinal)) return "HttpOnly";
            if (rule.EndsWith("auth-cookie-missing-secure", StringComparison.Ordinal)) return "Secure";
            return rule.EndsWith("auth-cookie-missing-same-site", StringComparison.Ordinal) ? "SameSite" : null;
        }

        private static bool DynamicHtmlOperand(JsonObject sink, List<JsonObject> facts)
        {
            if (V(sink, "rule_id") is not ("javascript-html-output" or "typescript-html-output" or "tsx-html-output") ||
                CaptureText(sink, "content")?.Trim() is not { Length: > 0 } content ||
                content[0] is '\'' or '"' && content[^1] == content[0]) return false;
            if (CaptureText(sink, "template") == null) return true;
            if (!facts.Any(f => V(f, "role") == "server_template_binding_context") ||
                !facts.Any(f => V(f, "role") == "template_configuration_context" && string.Concat(V(f, "excerpt").Where(c => !char.IsWhiteSpace(c))).Contains("autoescape:false"))) return false;
            if (content.Contains("...") || content.Contains("req.") || content.Contains("request.")) return true;
            static bool NameChar(char c) => char.IsAsciiLetterOrDigit(c) || c is '_' or '$';
            foreach (var line in content.Split('\n'))
            {
                int colon = line.IndexOf(':');
                if (colon < 0) continue;
                string name = line[..colon].Trim().TrimStart('{').Trim();
                string value = line[(colon + 1)..].TrimStart();
                if (name.Length > 0 && name.All(NameChar) && value.StartsWith(name, StringComparison.Ordinal) &&
                    (value.Length == name.Length || !NameChar(value[name.Length]))) return true;
            }
            return false;
        }

        private static string? RequestOrigin(List<JsonObject> facts, Origin origin)
        {
            foreach (var fact in facts.OrderBy(f => V(f, "role"), StringComparer.Ordinal).ThenBy(EvidencePath, ChangedSnapshot.PathOrder)
                .ThenBy(f => Num(f["location"]!["start"]!["byte_offset"])).ThenBy(f => V(f, "symbol"), StringComparer.Ordinal))
            {
                if (V(fact, "role") is not ("source_context" or "reference_use_context" or "exact_caller_context" or "upstream_caller_context" or "helper_definition_context")) continue;
                string text = string.Concat(V(fact, "excerpt").Where(c => !char.IsWhiteSpace(c))).ToLowerInvariant();
                bool requestSource = origin.Language switch
                {
                    "C#" => text.Contains("[fromquery]") || text.Contains("[frombody]") || text.Contains("request.query[") || text.Contains("request.form["),
                    "JavaScript" or "TypeScript" or "TSX" => text.Contains("req.query") || text.Contains("req.body") || text.Contains("req.params") ||
                        text.Contains("request.query") || text.Contains("request.body") || text.Contains("request.params"),
                    _ => false
                };
                if (requestSource || Str(fact["provenance"]?["engine"])?.Contains("bounded exact request-source argument", StringComparison.Ordinal) == true)
                    return $"The supplied bounded exact caller chain establishes that request data extracted at {EvidencePath(fact)}:{Start(fact)} reaches dynamic operand `{origin.Operand}` at this {origin.Style} boundary. This is a lexical argument handoff tied to the reviewed callable, not arbitrary repository-wide dataflow.";
            }
            return null;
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
                _ when Words(e, "cwe_candidates").Contains("CWE-352") && Tagged(e, "csrf") => "RequestIntegrity",
                _ when Tagged(e, "rejection-response-falls-through") || Tagged(e, "mismatch-not-rejected") => "FailOpen",
                _ => null
            };
            return family == null ? null : Questions.Value["invariants"]?[family];
        }
    }
}
