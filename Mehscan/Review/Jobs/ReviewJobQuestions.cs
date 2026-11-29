using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private static string[] PathQuestions(JsonObject candidate, JsonObject source, JsonObject sink, int protections)
        {
            if (NativePathQuestion(candidate, sink) is {} native) return [native];
            if (V(candidate, "capability") == "html_output" && Str(source["provenance"]?["engine"])?.EndsWith("bounded-mongo-callback-result-summary", StringComparison.Ordinal) == true)
                return ["Do the supplied Mongo producer, Express render binding, template expression, and effective template configuration show that attacker-controlled stored content reaches an execution-capable HTML, attribute, URL, CSS, or script context? Apply Marked or another sanitizer only to values it actually wraps, and verify that its configured version protects the relevant context."];
            if (V(candidate, "capability") == "cryptographic_hash" && Words(candidate, "cwe_candidates").Contains("CWE-916"))
                return ["Does the supplied DAO implementation persist this password value without a recognized password KDF such as Argon2, scrypt, PBKDF2 with adequate parameters, or bcrypt with an adequate cost? A commented example is not an executable transform."];
            if (Words(candidate, "cwe_candidates").Contains("CWE-943") && V(candidate, "capability") == "database_query" && V(sink, "rule_id").StartsWith("java-", StringComparison.Ordinal))
                return ["Does input control keys, operators, or raw query text in this Java driver call? Inspect the exact filter producer and any typed value slots or validation that constrain the filter."];
            if (Words(candidate, "cwe_candidates").Contains("CWE-943") && V(candidate, "capability") == "database_query")
                return ["Does the supplied DAO implementation interpolate this request-derived value into MongoDB $where JavaScript, and is there an executable rejecting scalar/range validation before the predicate is constructed?"];
            if (V(sink, "rule_id") == "csharp-request-controlled-role-assignment")
                return ["Does an exact server-owned caller role or policy guard protect this role assignment independently of the request-bound authorization and assignment booleans? Treat a hidden form field and bound model property as client-controlled, not as caller privilege proof."];
            if (V(sink, "rule_id") == "csharp-unverified-sso-cookie-token-issuance")
                return ["Does the application authenticate the SSO cookie with a server-held integrity key or framework data protector before reading the account identifier? Base64 decoding and JSON parsing alone do not establish authenticity.",
                    "Does the verified cookie identity select the same account for which this access token is issued, with issuer, audience, purpose, and replay protections appropriate to the SSO protocol?"];
            if (V(candidate, "capability") == "logging" && Words(candidate, "cwe_candidates").Contains("CWE-117"))
                return ["Can this exact request-derived log argument contain CR, LF, or effective record delimiters, and is it encoded or structurally separated before the deployed logger renders the record?"];
            var questions = new List<string>();
            foreach (string reason in Words(candidate, "uncertainty_reasons"))
            {
                string? question = reason switch
                {
                    "source_observation_not_high_confidence" when V(source, "capability") == "credential_material" =>
                        "Do the supplied declarations establish that this exact credential or signing-key material is embedded in the application rather than obtained from an authoritative secret provider?",
                    "source_observation_not_high_confidence" when V(source, "capability") is "uploaded_file_content" or "uploaded_file_path" or "file_upload" =>
                        "Does the shown framework binding establish that this exact file content, filename, or upload path is controlled by the remote caller?",
                    _ when reason.Contains("control_flow") => "Do the shown branch, exception, and early-return conditions allow the source-derived value to reach this sink on an executable path?",
                    _ when reason.Contains("parameter_binding") => "Does the shown framework binding map this exact request or RPC parameter to the handler value used by the sink?",
                    "message_event_origin_validation_unverified" => "Does the message handler validate event.origin and, where relevant, event.source before this data reaches the browser sink?",
                    "socket_message_producer_validation_unverified" => "Does the server authenticate and authorize the Socket.IO/WebSocket producer, and is this exact event field constrained or encoded before the DOM sink?",
                    "browser_storage_writer_origin_unverified" => "Which code can write this browser-storage key, and can attacker-controlled or cross-tenant data persist into the value read here?",
                    "browser_input_boundary_is_syntactic" => "Does this browser-derived value reach the exact DOM or navigation sink at runtime without a context-appropriate validation or sanitization step?",
                    "java_process_argument_behavior_unverified" => "How does the verified executable interpret this argument? Check whether it selects an option, expression, or input and whether the application constrains that use.",
                    _ when reason.Contains("origin") || reason.Contains("stored_file") || reason.Contains("stored_model") => "Obtain the producer/write handler and persistence validator for this stored field; does their exact value transformation preserve attacker-controlled content into retrieval?",
                    _ when reason.Contains("protection") || reason.Contains("validation_guard") => "Does the shown validation or transformation reject unsafe values, and is it applied to the same value before this sink?",
                    _ when reason.Contains("embedded_program") => "Does the supplied code establish the exact embedded program or interpreter invoked with the source-derived value?",
                    _ when reason.Contains("response_field") || reason.Contains("duplicate_key") => "Does the supplied object construction and response context expose the source-derived field on this executable path?",
                    _ => null
                };
                if (question == null) continue;
                if (V(source, "capability") == "stored_user_content")
                {
                    static string Where(JsonObject e) => $"{EvidencePath(e)}:{Start(e)}:{e["location"]!["start"]!["column"]}";
                    question += $" Trace the stored value read at {Where(source)} through its producer/write handler, persistence validator, and retrieval mapping; determine whether executable attacker content is preserved or rejected/encoded before this sink at {Where(sink)}.";
                }
                questions.Add(question);
            }
            if (protections == 0) questions.Add(Words(candidate, "cwe_candidates").Contains("CWE-352") ?
                "Can an attacker cause a cross-site request that carries the victim's browser-managed authority to this exact state-changing route, and what request-bound control rejects it? Establish effective cookie delivery rather than inferring it from an absent SameSite attribute." : Control(candidate));
            return Sorted(questions);
        }

        private static JsonObject Investigation(JsonObject anchor, string[] unresolved, string? symbol, bool cut, List<JsonObject> facts, bool pathReview)
        {
            string[] missing = cut ? [.. unresolved, "Retrieve the decision-critical review context omitted by truncation."] : unresolved;
            if (missing.Length == 0) return new() { ["readiness"] = "assessment" };
            string[] external = ["effective deployed", "deployment layer", "authoritative web-server", "proxy, gateway", "proxy or gateway", "cdn, ingress", "runtime-only"];
            bool External(string q) => external.Any(word => q.Contains(word, StringComparison.OrdinalIgnoreCase));
            var local = missing.Where(q => !External(q)).ToArray();
            var blockers = missing.Where(External).Select(q => $"The decisive fact requires deployment or runtime authority outside bounded repository inspection: {q}").ToArray();
            var plan = new JsonObject { ["readiness"] = local.Length > 0 ? "investigation" : "blocked", ["missing_facts"] = ScanReport.Strings(missing) };
            if (local.Length > 0)
            {
                int margin = V(anchor, "capability") == "html_output" ? 64 : 80;
                var location = pathReview ? anchor : facts.Where(f => symbol != null && Str(f["symbol"]) == symbol && Str(f["role"]) is "review_admission_helper_context" or "helper_definition_context" or "captured_definition_context")
                    .OrderBy(f => Str(f["role"]), StringComparer.Ordinal).ThenBy(EvidencePath, ChangedSnapshot.PathOrder)
                    .ThenBy(f => Num(f["location"]!["start"]!["byte_offset"])).FirstOrDefault() ?? anchor;
                var requests = new List<JsonObject> { new() { ["operation"] = "source", ["arguments"] = new JsonObject { ["path"] = EvidencePath(location),
                    ["start-line"] = Math.Max(1, Start(location) - margin).ToString(), ["end-line"] = (End(location) + margin).ToString() },
                    ["questions"] = ScanReport.Strings(local), ["purpose"] = "Inspect expanded source around the exact located helper or review anchor for the missing producer, control, branch, or consumer fact." } };
                if (symbol != null) requests.Add(new() { ["operation"] = "references", ["arguments"] = new JsonObject { ["symbol"] = symbol, ["limit"] = "20" }, ["questions"] = ScanReport.Strings(local),
                    ["purpose"] = $"If the preceding source lookup does not resolve the question, find bounded repository references for the exact captured identifier `{symbol}` before inferring its origin or applicable controls." });
                plan["lookup_requests"] = MapObjects(requests);
            }
            if (blockers.Length > 0) plan["blockers"] = ScanReport.Strings(blockers);
            var callers = facts.Where(f => V(f, "role") == "caller_context").OrderBy(EvidencePath, ChangedSnapshot.PathOrder)
                .ThenBy(f => Num(f["location"]!["start"]!["byte_offset"])).Take(3).ToArray();
            if (callers.Length > 0)
            {
                var questions = new List<string>(missing);
                var requests = new List<JsonObject>();
                foreach (var caller in callers)
                {
                    string question = $"For the separate caller at {EvidencePath(caller)}:{Start(caller)}, inspect {V(caller, "symbol")}: establish the actual argument's producer, intended authority and applicable controls. This example does not establish other callers safe or prove a taint flow.";
                    questions.Add(question);
                    if (requests.Count < 2) requests.Add(new() { ["operation"] = "source", ["arguments"] = new JsonObject {
                        ["path"] = EvidencePath(caller), ["start-line"] = Math.Max(1, Start(caller) - 15).ToString(), ["end-line"] = (End(caller) + 25).ToString() },
                        ["questions"] = ScanReport.Strings([question]), ["purpose"] = "Inspect this resolved consumer independently, then follow its argument or control only as needed; use supplied forwarding locators to reconnect it to the shared operation. Caller examples are incomplete." });
                }
                plan["missing_facts"] = ScanReport.Strings(questions);
                plan["lookup_requests"] = MapObjects(requests);
            }
            return plan;
        }

        private sealed record Origin(string Kind, string Operand, string Style, JsonNode Policy, bool Constrained, string Language)
        {
            internal string Title => Language == "C#" ? V(Policy, "title") : Kind == "SqlIdentifier" ?
                "Review dynamic SQL identifier selection" : V(Policy, "title").Replace("C# ", "", StringComparison.Ordinal);

            internal string Question
            {
                get
                {
                    string format = V(Policy, "unresolved");
                    int slot = format.IndexOf("{}", StringComparison.Ordinal);
                    return slot < 0 ? format : format[..slot] + Operand + format[(slot + 2)..].Replace("{}", Style);
                }
            }
            internal string Fact => (Kind, Constrained) switch
            {
                ("Sql", true) => $"The exact {Language} database query operand constructs SQL text through {Style} with dynamic operand `{Operand}`, whose constrained representation cannot introduce SQL tokens, affirmatively disproving SQL-syntax injection through that exact operand. Separate query-authorization concerns may remain.",
                ("Sql", false) => $"The exact {Language} database query operand constructs executable SQL text through {Style} with dynamic operand `{Operand}`. This is stronger than an ordinary query API observation, but its production origin or an exact constraining invariant is not established by composition syntax alone.",
                ("LdapFilter", true) => $"The exact dynamic LDAP filter operand `{Operand}` is passed through the observed context-specific LDAP filter encoder before query construction, affirmatively preventing that value from changing filter grammar.",
                ("LdapDistinguishedName", true) => $"The exact dynamic LDAP distinguished-name operand `{Operand}` is passed through the observed context-specific distinguished-name encoder before use, affirmatively preventing that value from changing DN grammar.",
                _ => $"The exact {Language} operand `{Operand}` crosses a {Policy["boundary"]} boundary through {Style}. This is stronger than an ordinary API observation, but its production origin or an exact constraining invariant is not established by local syntax alone."
            };
        }

        private static Origin? DecisionOrigin(JsonObject e, JsonObject[] nearby)
        {
            if (!Tagged(e, "review-origin:decision-critical")) return null;
            string? language = V(e, "rule_id").Split('-', 2)[0] switch
            {
                "csharp" => "C#", "java" => "Java", "javascript" => "JavaScript", "typescript" => "TypeScript", "tsx" => "TSX", _ => null
            };
            if (language == null || V(e, "kind") != "sink" && !(V(e, "kind") == "sensitive_operation" &&
                V(e, "capability") == "database_query" && Words(e, "cwe_candidates").Contains("CWE-943"))) return null;
            Origin? From(string key, string style, bool constrained, params ReadOnlySpan<string> roles)
            {
                foreach (string role in roles)
                    if (CaptureText(e, role) is {} operand) return new(key, operand.Trim(), style, Questions.Value["origins"]![key]!, constrained, language);
                return null;
            }
            switch (V(e, "capability"))
            {
                case "database_query" when Tagged(e, "query-role:stored-procedure-name"): return From("SqlIdentifier", "stored-procedure command target", false, "dynamic_operand", "query");
                case "database_query" when Tagged(e, "dynamic-query-composition"):
                    string? style = Words(e, "tags").FirstOrDefault(s => s.StartsWith("query-composition:"));
                    return style == null ? null : From("Sql", style[18..], Tagged(e, "dynamic-origin:constrained-scalar"), "dynamic_operands", "dynamic_operand");
                case "database_query" when Tagged(e, "dynamic-query-operand"): return From("SqlOperand", "raw-query API", false, "dynamic_operand", "query");
                case "database_query" when Tagged(e, "dynamic-nosql-structure"):
                    string shape = Tagged(e, "nosql-structure:executable-predicate") ? "executable predicate" : Tagged(e, "nosql-structure:raw-document-text") ? "raw document text" :
                        Tagged(e, "nosql-structure:expression-syntax") ? "expression syntax" : Tagged(e, "nosql-structure:fixed-keys-unknown-values") ? "fixed keys with unresolved values" : "unknown document structure";
                    return From("RawNosql", shape, false, "dynamic_operand", "nosql_expression", "nosql_query", "filter", "code");
                case "html_output": return From("TrustedHtml", "trusted-markup API", false, "content", "html");
                case "process_execution":
                    string? command = KnownString(e, "command") ? Str(e["context"]!["literals"]!["command"]!["value"]!["value"]) : null;
                    if (Tagged(e, "shell-command-text") || CaptureText(e, "arguments") != null && command is "sh" or "bash" or "cmd" or "cmd.exe" or "powershell" or "pwsh")
                        return From("ShellCommand", "shell process API", false, "shell_command", "arguments", "command");
                    if (Objects(e["context"]?["operand_facts"]).Any(f => V(f, "role") == "process_options" && (V(f, "kind") == "operand_boundary" || V(f, "kind") == "process_shell_mode" && V(f, "value") == "unresolved")))
                        return From("ProcessOptions", "process launch API", false, "process_options_operand", "arguments", "command");
                    return From("ProcessExecutable", "process launch API", false, "executable", "command");
                case "dynamic_code_execution": return From("DynamicCode", "runtime evaluator", false, "code");
                case "template_evaluation": return From("TemplateSource", "template evaluator", false, "template");
                case "outbound_network_request": return From("OutboundDestination", "outbound request API", false, "endpoint", "url", "destination");
                case "redirect": return From("RedirectDestination", "redirect API", false, "location", "destination", "url");
                case "deserialization": return From("ObjectDeserialization", "code-capable object deserializer", false, "payload", "stream");
                case "xpath_query": return From("XpathExpression", "XPath evaluator", false, "expression");
                case "ldap_query":
                    bool filter = CaptureText(e, "filter") != null;
                    string role = filter ? "filter" : "distinguished_name";
                    bool guarded = nearby.Any(v => V(v, "kind") == "validation" && V(v, "capability") == (filter ? "ldap_filter_encoding" : "ldap_distinguished_name_encoding") &&
                        JsonNode.DeepEquals(v["captures"]?[role]?["location"], e["captures"]?[role]?["location"]));
                    return From(filter ? "LdapFilter" : "LdapDistinguishedName", filter ? "LDAP filter API" : "LDAP distinguished-name API", guarded, role);
                default: return null;
            }
        }
    }
}
