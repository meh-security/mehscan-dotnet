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
            bool conditionalNoSql = Tagged(anchor, JavaScriptDocument.ConditionalNoSqlResearchTag);
            var items = marker ? [anchor] : groups[(path, symbol)].Where(e => e == anchor || LocalContext(anchor, e))
                .OrderBy(e => Num(e["location"]!["start"]!["byte_offset"])).ThenBy(e => V(e, "rule_id"), ChangedSnapshot.PathOrder).ToArray();
            bool cut = false;
            var facts = new List<JsonObject> { SourceFact("source_context", symbol, anchor["location"]!, items.Min(Start), items.Max(End), null,
                "mehscan bounded observation-review source 1", ref cut, anchor) };
            if (conditionalNoSql && anchor["captures"]?["conditional_value"] is {} conditionalValue)
                facts.Add(SourceFact("nosql_conditional_value_context", symbol, conditionalValue["location"]!, Start(conditionalValue), End(conditionalValue),
                    null, "mehscan bounded observation-review source 1", ref cut));
            if (V(anchor, "capability") == "authorization" && items.Any(e => Tagged(e, "generated-crud")))
                facts.Add(SourceFact("generated_route_registration_context", symbol, anchor["location"]!, items.Min(Start) - 192, items.Max(End) + 12,
                    null, "bounded generated route and preceding registration scope 1", ref cut, margin: 0));
            bool auxiliary = AddFrameworks(facts, [path]);
            var languageFacts = AddObservationLanguageFacts(facts, anchor, items);
            auxiliary |= languageFacts.Truncated;
            auxiliary |= items.Length > 100;
            items = [anchor, .. items.Where(e => e != anchor).Take(99)];

            input.Profile?.Finish("observation_pre_origin");
            var origin = DecisionOrigin(anchor, items);
            if (origin != null && JavaScriptAnalysis.Supports(input.Files[path].Language))
                auxiliary |= javaScriptNames.Value.ExactCallerOrigins(facts, path, symbol, (int)Num(anchor["location"]!["start"]!["byte_offset"])!, origin.Operand);
            input.Profile?.Finish("observation_origin");
            var invariant = items.Select(OperationInvariant).FirstOrDefault(v => v != null);
            var rustBoundary = RustBoundaryContract(anchor);
            const string conditionalQuestion = "What does each reachable branch return, and how does the database API interpret the composed predicate?";
            string title = Str(invariant?["title"]) ?? rustBoundary?.Title ?? origin?.Title ??
                (conditionalNoSql ? "Review a conditional NoSQL predicate operand" :
                    $"Review non-path {string.Join("/", Sorted(Words(anchor, "cwe_candidates")))} observation for {Capability(anchor).ToLowerInvariant()}");
            string question = Str(invariant?["security_question"]) ?? rustBoundary?.Question ?? Str(origin?.Policy["security_question"]) ??
                (conditionalNoSql ? conditionalQuestion : V(anchor, "capability") == "resource_access" && Words(anchor, "cwe_candidates").Contains("CWE-639") ?
                "Does this resource selection allow a protected read, disclosure or action beyond the caller's intended authority? Establish the actual effect and applicable policy; a selected key or observable response difference alone is not a bypass." :
                $"Does the supplied context establish a concrete weakness involving {string.Join(", ", Sorted(items.Select(Capability)))}, rather than only the observed syntax or API boundary?");
            var semantics = new List<string> { "This is a bounded observation neighborhood, not a deterministic source-to-sink relationship or vulnerability verdict." };
            var tags = Sorted(items.Where(e => Words(e, "tags").Any()).Select(e => $"{e["rule_id"]}: {string.Join(", ", Words(e, "tags"))}"));
            if (tags.Length > 0) semantics.Add($"Observed rule semantics: {string.Join("; ", tags)}.");
            if (kind == "sensitive_operation") semantics.Add("A sensitive operation or boundary is present, but unsafe syntax or API presence alone does not establish a violated invariant, attacker reachability, or security impact.");
            if (marker) semantics.Add("This review-admission marker establishes the boundary and effect named by its tags. It requires review of the named invariant but does not establish that the invariant is violated.");
            if (kind == "security_configuration" && V(anchor, "rule_id") != "csharp-minimal-anonymous-state-change-review")
                semantics.Add("Repository configuration evidence does not prove the effective deployed value or which application, framework, proxy, gateway, ingress, mesh, or platform layer owns it.");
            var basis = new JsonObject { ["relationship"] = Str(invariant?["relationship"]) ?? rustBoundary?.Relationship ??
                Str(origin?.Policy["relationship"]) ?? "bounded_non_path_observation",
                ["security_question"] = question, ["observations"] = MapObjects(items.DistinctBy(e => V(e, "rule_id")).Select(Basis)), ["deterministic_facts"] = ScanReport.Strings(semantics) };
            AddGuidance(basis, items);
            var established = items.Select(e => $"Observed {DebugLabel(V(e, "kind"))} rule {e["rule_id"]} for {Capability(e)} at {EvidencePath(e)}:{Start(e)}; this observation alone does not establish a source-to-sink relationship.").ToList();
            if (Tagged(anchor, PythonDocument.MutationTag))
                established.Add("The Python route declaration reaches the recorded write API through bound source calls. Verify the runtime policy, selected resource and authority for the action.");
            else if (marker && rustBoundary == null) established.Add($"The bounded classifier recorded `{CaptureText(anchor, "operation") ?? "unknown operation"}` as a candidate operation with a `{CaptureText(anchor, "effect") ?? "mutation"}` text hint for `{Words(anchor, "tags").FirstOrDefault(t => t.StartsWith("review-invariant:"))?[17..] ?? "security"}` review. Verify the registered boundary and executable effect; names, documentation and this marker do not establish a mutation or missing control.");
            string rule = V(anchor, "rule_id");
            string? cookieOmission = CookieOmission(rule);
            if (cookieOmission != null) established.Add(CookieOmissionFact(cookieOmission));
            if (rule == "typescript-registration-rejection-fallthrough-review")
                established.Add("The supplied registration excerpt explicitly establishes that an invalid-input response is sent without returning before execution continues through `next()` to later registration middleware.");
            bool directSelector = V(anchor, "capability") == "resource_access" && CaptureText(anchor, "filter") is {} filter &&
                items.Any(e => V(e, "kind") == "source" && V(e, "capability") == "http_request_data" && CaptureText(e, "name")?.Trim() is {} fieldName &&
                    JsIdentifier(fieldName) && new[] { "req.params.", "req.body.", "req.query." }.Any(prefix => filter.Contains(prefix + fieldName)));
            var selectedResource = V(anchor, "capability") == "resource_access" ? anchor["context"]?["resource_policy"] : null;
            string? resourceState = Str(selectedResource?["state"]), resourceBasis = Str(selectedResource?["basis"]) ?? "";
            if (directSelector && resourceState is null or "unknown")
                established.Add("The request-data capture is used directly in this exact resource selector; authentication alone does not establish object ownership.");
            if (resourceState == "owner_scoped")
                established.Add($"The resource selector has a local owner/tenant identity binding ({resourceBasis}). This establishes selector structure, not the authenticity or integrity of the subject supplying it.");
            if (resourceState is "public_catalog" or "shared_resource")
                established.Add($"The selected resource is shared {(resourceState == "public_catalog" ? "public catalog" : "application")} data rather than a user-owned object, affirmatively disproving an object-ownership violation for this exact resource-access review ({resourceBasis}).");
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
            if (rule == RustDocument.SharedStateRule)
                established.Add("The Rust source captures show a row load, a rejecting limit check, an increment and a persistence call on the same bound row. The persistence and guard definitions provide source context for reviewing caller applicability and database atomicity.");
            else if (Tagged(anchor, "review-invariant:shared-state-limit-enforcement"))
                established.Add($"The bounded Next.js classifier established a read-check-derive-write sequence for resource `{CaptureText(anchor, "state_resource") ?? "unknown resource"}`: loaded value `{CaptureText(anchor, "current_value") ?? "unknown current value"}`, caller-requested delta `{CaptureText(anchor, "requested_delta") ?? "unknown requested delta"}`, and derived value `{CaptureText(anchor, "derived_value") ?? "unknown derived value"}` reach the persisted effect at {path}:{Start(anchor)}. The supplied local limit check is established separately; database atomicity remains unresolved until exact adapter semantics are supplied.");
            if (Tagged(anchor, "review-invariant:state-transition-enforcement") && CaptureText(anchor, "request_field") is {} field &&
                CaptureText(anchor, "next_state") is {} next && CaptureText(anchor, "state_resource") is {} resource)
                established.Add($"The bounded {(rule.StartsWith("csharp-", StringComparison.Ordinal) ? "ASP.NET Core" : "Next.js")} classifier established that request field `{field}` supplies next-state expression `{next}` to the state-changing operation for resource `{resource}` at {path}:{Start(anchor)}. This establishes the exact operation relationship; it does not prove which current-to-next transitions policy allows.");
            var open = new List<string>(); var missing = new List<string>();
            if (conditionalNoSql) { open.Add(conditionalQuestion); missing.Add(conditionalQuestion); }
            else if (kind == "sink" && V(anchor, "capability") == "outbound_network_request" && Str(anchor["context"]?["runtime_environment"]) == "browser")
            {
                const string check = "This request executes in browser-only code. Can attacker-controlled input redirect it to an unintended origin, leak credentials or data, or bypass an intended client trust boundary? Do not classify it as server-side SSRF unless separate evidence shows server execution.";
                open.Add(check);
                if (knownOrigin == null) missing.Add(check);
            }
            else if (BrowserEndpointQuestion(items, facts) is {} endpointQuestion) { open.Add(endpointQuestion); missing.Add(endpointQuestion); }
            else if (origin is { Constrained: false } && knownOrigin == null) { open.Add(origin.Question); missing.Add(origin.Question); }
            else if (directSelector)
            {
                const string check = "Does this request-selected resource reach a sensitive read, mutation, or response without a later owner or tenant constraint?";
                open.Add(check);
                if (resourceState is null or "unknown") missing.Add(check);
            }
            else if (kind == "sink") open.Add(items.Any(e => V(e, "kind") == "source") ?
                "Does the supplied source influence the security-sensitive sink input? The deterministic engine did not admit a path." : "What is the exact origin of the security-sensitive sink input?");
            if (origin == null && DynamicHtmlOperand(anchor, facts))
                missing.Add($"Does the exact HTML output operand at {path}:{Start(anchor)} come from request-controlled or mutable stored content, and is that value protected for its browser output context? Inspect the producer and rendered binding or response callback before deciding.");
            if (kind == "security_configuration" && cookieOmission == null)
            {
                if (rule == "typescript-registration-rejection-fallthrough-review")
                    open.Add("After sending the invalid-registration response, does execution return or otherwise stop before the persistence middleware runs? Calling `next()` after the rejection can preserve the invalid account despite the response status.");
                else if (rule.EndsWith("-knowledge-based-password-recovery-review", StringComparison.Ordinal))
                {
                    const string check = "Can publicly discoverable or guessable personal knowledge satisfy this security-answer check and reset an account password, and does effective per-account throttling materially prevent guessing? Verify the recovery design, not only whether the submitted answer matches its stored HMAC.";
                    open.Add(check); missing.Add(check);
                }
                else if (V(anchor, "capability") == "random_generation" && rule.EndsWith("insecure-security-randomness", StringComparison.Ordinal))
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
            if (kind == "sensitive_operation" && !conditionalNoSql)
                open.Add(RustBoundaryQuestion(anchor) ?? NativeObservationQuestion(anchor) ?? "Does the observed sensitive operation establish a concrete weakness in this context?");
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
            if (facts.Any(f => V(f, "role") == "frontend_imported_helper_context"))
                established.Add("The packet supplies application helper bodies located through bounded import/workspace/path-alias navigation. These excerpts are not a sanitization or runtime-binding proof. Inspect the complete transformations, actual options and relevant configuration when it could change this call; do not infer safety from helper names or invent an override without evidence.");
            if (facts.Any(f => V(f, "role") == "frontend_prop_caller_context"))
            {
                established.Add("The packet locates JSX callers of the raw-output component and their explicit prop expressions. This is bounded syntax navigation, not proof of attacker control, reaching values, sanitization or caller completeness.");
                if (languageFacts.FrontendTruncated) missing.Add("The JSX caller sample is partial: omitted callers, spread/duplicate props, or parser error regions may remain. Inspect the listed caller's effective prop value and remaining component references before generalizing a caller-specific conclusion.");
            }
            string? lookup = missing.SelectMany(q => q.Split('`').Where((_, i) => i % 2 == 1)).FirstOrDefault(Identifier) ??
                items.SelectMany(e => (e["captures"] as JsonObject ?? []).Select(p => V(p.Value!, "text").Trim().TrimStart('@', '$'))).FirstOrDefault(Identifier);
            var result = MakeReview(id, path, basis, established, missing.ToArray(), facts, open.ToArray(), cut, items[0], lookup, auxiliary);
            if (origin is { Constrained: true, Kind: "LdapFilter" or "LdapDistinguishedName" })
                result["decision_facts"]!["effective_controls"] = ScanReport.Strings([origin.Kind == "LdapFilter"
                    ? "A context-specific LDAP filter encoder applies to the exact dynamic operand before query construction."
                    : "A context-specific LDAP distinguished-name encoder applies to the exact dynamic operand before use."]);
            if (resourceState == "owner_scoped")
                result["decision_facts"]!["effective_controls"] = ScanReport.Strings(["The resource selector is constrained to its supplied subject. Credential acceptance, relevant state writers and check-to-effect ordering require separate review when material."]);
            result["title"] = title;
            result["anchor_evidence_ids"] = new JsonArray(Copy(anchor["id"]));
            result["evidence"] = MapObjects(items.Select(e => (JsonObject)e.DeepClone()));
            var review = Normalize(result, "ObservationReview");
            input.Profile?.Finish("observation_post_origin");
            if (input.Profile != null) input.Profile.Observations++;
            return review;
        }

        private static string CookieOmissionFact(string attribute) =>
            $"The application source explicitly emits an authentication cookie without the {attribute} attribute. No authoritative deployed rewrite that adds this attribute is supplied; a possible external rewrite changes deployment exposure or remediation ownership, not the source-level omission.";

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
