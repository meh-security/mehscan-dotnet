using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private readonly ReviewJobInputs input;
        private readonly int context;
        private readonly ILookup<(string, string), JsonObject> groups;
        private readonly Dictionary<string, SourceText> sources = [];
        private readonly ILookup<string, JsonObject> secrets;
        private readonly Lazy<List<(string Scope, JsonObject Fact)>> frameworks;
        private static readonly Lazy<JsonNode> Questions = new(() =>
        {
            using var file = typeof(ReviewBundles).Assembly.GetManifestResourceStream("review-questions.json")!;
            return JsonNode.Parse(file)!;
        });

        internal JobRenderer(ReviewJobInputs input, int context)
        {
            this.input = input;
            this.context = context;
            frameworks = new(Frameworks);
            secrets = input.Evidence.Values.Where(e => V(e, "kind") == "secret").ToLookup(EvidencePath);
            groups = input.Evidence.Values.ToLookup(e => (EvidencePath(e), GroupSymbol(e)));
        }

        private static string V(JsonNode node, string field) => Str(node[field])!;
        private static string Capability(JsonNode e) => DebugLabel(V(e, "capability"));
        private static int Start(JsonNode e) => checked((int)Num(e["location"]!["start"]!["line"])!.Value);
        private static int End(JsonNode e) => checked((int)Num(e["location"]!["end"]!["line"])!.Value);
        private static string Control(JsonNode e) => Str(Questions.Value["controls"]?[Capability(e)]) ?? Str(Questions.Value["controls"]!["_"])!;
        private static bool ExternalControl(JsonNode e) => V(e, "capability") is "cookie_configuration" or "tls_configuration" or "http_header_output" or "http_request_handling";
        private static string[] Sorted(IEnumerable<string> values) => values.Distinct(StringComparer.Ordinal).Order(ChangedSnapshot.PathOrder).ToArray();
        private static JsonObject TypedReview(JsonObject value, string type) => FindingContract.ReadReview(JsonSerializer.SerializeToElement(value, OutputContext.Default.JsonObject), type);
        private static JsonObject ExcerptTruncation(bool cut)
        {
            var result = new JsonObject { ["occurred"] = cut };
            if (cut) result["roles"] = new JsonArray((JsonNode)"primary_source_sink_or_control_context");
            result["decision_critical"] = cut;
            return result;
        }

        private JsonObject SourceFact(string role, string symbol, JsonNode location, int first, int last, string? evidenceId, string engine, ref bool cut)
        {
            var anchor = location.Deserialize(OutputContext.Default.Location)!;
            if (!sources.TryGetValue(anchor.Path, out var source)) sources.Add(anchor.Path, source = new(input.Files[anchor.Path]));
            var range = source.ReviewWindow(Math.Max(1, first - context), last + context, anchor, out bool clipped);
            cut |= clipped;
            var bytes = source.Bytes.AsSpan(range.Start.ByteOffset, range.End.ByteOffset - range.Start.ByteOffset);
            byte[]? redacted = null;
            foreach (var secret in secrets[anchor.Path])
            {
                var loc = secret["location"]!.Deserialize(OutputContext.Default.Location)!;
                int start = Math.Max(loc.Start.ByteOffset, range.Start.ByteOffset), end = Math.Min(loc.End.ByteOffset, range.End.ByteOffset);
                if (end <= start) continue;
                redacted ??= bytes.ToArray();
                redacted.AsSpan(start - range.Start.ByteOffset, end - start).Fill((byte)'*');
            }
            string excerpt = Encoding.UTF8.GetString(redacted == null ? bytes : redacted);
            var point = JsonSerializer.SerializeToNode(range, OutputContext.Default.Location)!;
            var provenance = new JsonObject { ["resolution"] = "textual", ["engine"] = engine };
            if (evidenceId == null)
                evidenceId = EvidenceId.Hash("fact-artifact-", WireJson(new JsonArray((JsonNode)role, (JsonNode)symbol, point.DeepClone(), (JsonNode)excerpt, provenance.DeepClone())));
            return new() { ["role"] = role, ["symbol"] = symbol, ["location"] = point, ["excerpt"] = excerpt, ["evidence_id"] = evidenceId, ["provenance"] = provenance };
        }

        private static JsonObject Basis(JsonObject evidence)
        {
            var basis = Pick(evidence, "rule_id", "kind", "capability", "cwe_candidates", "tags");
            if (basis["cwe_candidates"] == null) basis.Remove("cwe_candidates");
            if (basis["tags"] == null) basis.Remove("tags");
            if (evidence["captures"] is JsonObject captures && captures.Count > 0)
            {
                var values = new JsonObject();
                foreach (var (key, capture) in captures.OrderBy(p => p.Key, ChangedSnapshot.PathOrder).Take(12))
                {
                    string text = string.Join(' ', V(capture!, "text").Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
                    bool literal = text.Length >= 2 && text[0] is '\'' or '"' && text[^1] == text[0];
                    if (literal && new[] { "password", "secret", "credential", "private_key", "api_key" }.Any(s => key.Contains(s, StringComparison.OrdinalIgnoreCase)))
                        text = "<redacted security-sensitive literal>";
                    else if (text.Length > 200)
                    {
                        int end = 0, count = 0;
                        foreach (var rune in text.EnumerateRunes()) { if (count++ == 200) break; end += rune.Utf16SequenceLength; }
                        if (end < text.Length) text = text[..end] + "...";
                    }
                    values[key] = text;
                }
                basis["captures"] = values;
            }
            if (evidence["context"]?["configuration_dependencies"] is {} dependencies) basis["configuration_dependencies"] = dependencies.DeepClone();
            if (RuleCatalog.ReviewGuides.Value.TryGetValue(V(evidence, "rule_id"), out var guide))
            {
                basis["rule_title"] = guide.Title;
                basis["rule_note"] = guide.Note;
            }
            return basis;
        }

        private static void AddGuidance(JsonObject basis, IEnumerable<JsonObject> evidence)
        {
            var guides = evidence.Select(e => RuleCatalog.ReviewGuides.Value.GetValueOrDefault(V(e, "rule_id"))).OfType<RuleGuidance>().ToArray();
            foreach (string key in new[] { "investigate", "verify", "exclude" })
            {
                string[] values = Sorted(guides.SelectMany(g => key switch { "investigate" => g.Investigate, "verify" => g.Verify, _ => g.Exclude }));
                if (values.Length > 0) basis[key] = ScanReport.Strings(values);
            }
        }

        internal JsonObject PathReview(string id, JsonObject raw)
        {
            var c = TypedReview(raw, "Candidate");
            var source = input.Evidence[V(c["source"]!, "id")]; var sink = input.Evidence[V(c["sink"]!, "id")];
            var protections = Objects(c["protections"]).Select(e => input.Evidence[V(e, "id")]).ToArray();
            var steps = Objects(c["steps"]).ToArray();
            var claims = steps.Where(s => V(s, "kind") is "assignment" or "alias" or "ineffective_protection").Select(s => Str(s["symbol"]))
                .OfType<string>().Where(s => s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Length >= 5 && s.IndexOfAny("\n\r()[]{}=;/".ToCharArray()) < 0).Take(4).ToArray();
            string sourceRule = V(source, "rule_id"), sinkRule = V(sink, "rule_id");
            var semantics = new List<string> { $"The deterministic engine admitted a bounded relationship from source rule {sourceRule} to sink rule {sinkRule}; this is stronger than proximity but remains a review lead rather than a vulnerability verdict." };
            foreach (var (label, e) in new[] { ("Source", source), ("Sink", sink) })
                if (Words(e, "tags").Any()) semantics.Add($"{label} rule semantics: {string.Join(", ", Words(e, "tags"))}.");
            if (claims.Length > 0) semantics.Add($"Bounded relationship semantics: {string.Join(" -> ", claims)}.");
            semantics.Add(protections.Length > 0 ? $"The bounded path links {protections.Length} protection observation(s); verify that each applies to the same value and security context." :
                ExternalControl(c) ? "No protection evidence is linked to this bounded path. The effective control may be owned by the application, framework, proxy, gateway, ingress, mesh, or platform; the authoritative deployed layer is not proved by repository absence." :
                "No protection evidence is linked to this bounded path. This application-owned sink requires a control tied to the same source-derived value; do not treat a generic proxy or gateway policy as an equivalent control.");
            var ineffective = steps.Where(s => V(s, "kind") == "ineffective_protection").Select(s => Str(s["symbol"])).OfType<string>().ToArray();
            if (ineffective.Length > 0) semantics.Add($"The bounded path identifies ineffective control context, not protection evidence: {string.Join("; ", ineffective)}.");
            semantics.Add($"Relationship provenance: {c["provenance"]!["engine"]} with maximum propagation depth {c["provenance"]!["maximum_propagation_depth"]}.");
            var basis = new JsonObject { ["relationship"] = "deterministic_bounded_path", ["security_question"] = claims.Length == 0 ?
                $"Can the bounded source influence the {Capability(c)} behavior at runtime without an effective context-appropriate protection?" :
                $"Does this bounded relationship establish the rule-specific weakness described by these path semantics, after applying the supplied protections and unresolved facts: {string.Join(" -> ", claims)}?",
                ["source"] = Basis(source), ["sink"] = Basis(sink), ["deterministic_facts"] = ScanReport.Strings(semantics) };
            if (protections.Length > 0) basis["protections"] = MapObjects(protections.Select(Basis));
            AddGuidance(basis, protections.Prepend(sink).Prepend(source));

            bool cut = false;
            var facts = new List<JsonObject>();
            foreach (var step in steps)
            {
                string kind = V(step, "kind"), role = kind is "source" or "sink" or "protection" or "ineffective_protection" ? kind + "_context" : "intermediate_context";
                string symbol = Str(step["symbol"]) ?? Str((step == steps[0] ? source : step == steps[^1] ? sink : null)?["enclosing_symbol"]) ?? DebugLabel(kind).ToLowerInvariant();
                facts.Add(SourceFact(role, symbol, step["location"]!, Start(step), End(step), Str(step["evidence_id"]), "mehscan bounded path-review source 1", ref cut));
            }
            AddFrameworks(facts, steps.Select(EvidencePath).ToHashSet());
            var established = new List<string> { $"The deterministic engine admitted a bounded relationship from source rule {sourceRule} to sink rule {sinkRule}.",
                $"The source is at {EvidencePath(source)}:{Start(source)} and the sink is at {EvidencePath(sink)}:{Start(sink)}.", $"The bounded path state is {DebugLabel(V(c, "state"))}." };
            established.AddRange(claims.Select(claim => $"The bounded path records this rule-specific behavior: {claim}."));
            established.AddRange(ineffective.Select(x => $"The supplied context identifies {x} as ineffective; do not count it as an effective control for this path."));
            if (protections.Length == 0) established.Add("No effective protection evidence is linked to this exact bounded value relationship.");
            var questions = PathQuestions(c, source, sink, protections.Length);
            var missing = questions.Where(q => ExternalControl(c) && q.Contains("What exact control is effective at the authoritative") || q.StartsWith("Obtain the producer/write handler", StringComparison.Ordinal)).ToArray();
            var result = MakeReview(id, EvidencePath(sink), basis, established, missing, facts, questions, cut, sink, null);
            result["candidate"] = c;
            return Normalize(result, "PathReview");
        }

        private JsonObject MakeReview(string id, string path, JsonObject basis, List<string> established, string[] missing, List<JsonObject> facts, string[] questions, bool cut, JsonObject anchor, string? lookup)
        {
            var decision = new JsonObject { ["established"] = ScanReport.Strings(established) };
            if (missing.Length > 0) decision["unresolved"] = ScanReport.Strings(missing);
            var result = new JsonObject { ["id"] = id, ["review_basis"] = basis, ["decision_facts"] = decision, ["investigation"] = Investigation(anchor, missing, lookup, cut),
                ["facts"] = MapObjects(facts.OrderBy(f => Str(f["role"]), StringComparer.Ordinal).ThenBy(EvidencePath, ChangedSnapshot.PathOrder)
                    .ThenBy(f => Num(f["location"]!["start"]!["byte_offset"])).ThenBy(f => Str(f["symbol"]), StringComparer.Ordinal).DistinctBy(f => (V(f, "role"), WireJson(f["location"]!), V(f, "symbol"), V(f, "excerpt")))),
                ["open_questions"] = ScanReport.Strings(questions), ["truncation"] = ExcerptTruncation(cut) };
            if (input.Files[path].Language is {} language) result["language"] = language.ToString().ToLowerInvariant();
            return result;
        }

        private static JsonObject Normalize(JsonObject result, string type)
        {
            var review = TypedReview(result, type);
            review.Remove("context_truncated");
            return review;
        }
    }
}
