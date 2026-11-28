using System.Text;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject[] ReviewAnchors(JsonObject review)
    {
        var ids = Words(review, "anchor_evidence_ids").ToHashSet(StringComparer.Ordinal);
        return Objects(review["evidence"]).Where(e => ids.Contains(Str(e["id"])!)).ToArray();
    }

    private static string PlaybookBucket(string capability, IEnumerable<string> tags)
    {
        var set = tags.ToHashSet(StringComparer.Ordinal);
        if (set.Contains("review-invariant:credential-lifecycle")) return "credential_state";
        if (set.Contains("review-invariant:action-resource-authorization") || capability == "authorization") return "authorization";
        if (set.Overlaps(["csrf", "review-invariant:object-binding", "review-invariant:request-integrity", "review-invariant:fail-open",
            "review-invariant:authoritative-value-binding", "review-invariant:state-transition-enforcement", "review-invariant:shared-state-limit-enforcement"])) return "state_integrity";
        return capability switch
        {
            "process_execution" or "ldap_query" or "xpath_query" or "dynamic_code_execution" or "template_evaluation" or "database_query" or
                "html_output" or "deserialization" or "xml_parsing" => "interpreted_input",
            "filesystem_read" or "filesystem_write" or "outbound_network_request" or "redirect" or "resource_access" => "resource_boundary",
            "cryptographic_hash" or "cryptographic_encryption" or "random_generation" or "token_generation" or "cookie_configuration" or "cors_configuration" => "crypto_configuration",
            "buffer_length_publication" or "container_borrow_lifetime" or "exceptional_ownership_cleanup" => "native_memory",
            _ => "operation_policy"
        };
    }

    private static void ProjectFacts(JsonObject review, JsonNode anchor)
    {
        if (Str(review["investigation"]!["readiness"]) == "assessment") return;
        int Offset(JsonNode loc, string side) => checked((int)Num(loc[side]!["byte_offset"])!.Value);
        int Priority(JsonObject fact)
        {
            var location = fact["location"]!;
            string? role = Str(fact["role"]);
            if (role is "source_context" or "sink_context" or "anchor_context" && Str(location["path"]) == Str(anchor["path"]) &&
                Offset(location, "start") <= Offset(anchor, "start") && Offset(location, "end") >= Offset(anchor, "end")) return 0;
            return role switch { "caller_context" => 1, "caller_bridge_context" => 2, "helper_definition_context" when Str(fact["provenance"]!["resolution"]) == "ast" => 3, _ => 4 };
        }
        int retained = 0, fileBytes = 0;
        foreach (var fact in Objects(review["facts"]).OrderBy(Priority))
        {
            string text = Str(fact["excerpt"])!, role = Str(fact["role"])!;
            int bytes = Encoding.UTF8.GetByteCount(text);
            var loc = fact["location"]!;
            if (role is "file_content_read_context" or "possible_file_content_writer_context" or "possible_sensitive_content_copy_context" or
                "possible_sensitive_content_definition_context" or "file_content_search_limit_context" && bytes <= 2048 && fileBytes + bytes <= 3072)
            {
                fileBytes += bytes;
                continue;
            }
            if (Priority(fact) == 0 && bytes > 1536 && bytes == Offset(loc, "end") - Offset(loc, "start"))
            {
                int start = Offset(loc, "start"), focus = Offset(anchor, "start") - start, end = Offset(anchor, "end") - start;
                if (end - focus <= 1536)
                {
                    byte[] utf8 = Encoding.UTF8.GetBytes(text);
                    int left = Math.Max(0, focus - (1536 - end + focus) / 2), right = Math.Min(bytes, left + 1536);
                    while (right < bytes && (utf8[right] & 0xc0) == 0x80) right--;
                    while (left < right && (utf8[left] & 0xc0) == 0x80) left++;
                    if (left <= focus && right >= end)
                    {
                        var origin = loc["start"]!;
                        JsonObject Position(int at)
                        {
                            var prefix = utf8.AsSpan(0, at);
                            int lineBreaks = prefix.Count((byte)'\n'), lastBreak = prefix.LastIndexOf((byte)'\n');
                            int column = lastBreak < 0 ? (int)Num(origin["column"])!.Value : 1;
                            foreach (byte b in prefix[(lastBreak + 1)..]) if ((b & 0xc0) != 0x80) column++;
                            return new() { ["line"] = Num(origin["line"])!.Value + (ulong)lineBreaks, ["column"] = column, ["byte_offset"] = start + at };
                        }
                        var first = Position(left); var last = Position(right);
                        loc["start"] = first; loc["end"] = last;
                        fact["excerpt"] = Encoding.UTF8.GetString(utf8, left, right - left);
                        bytes = right - left;
                    }
                }
            }
            var provenance = fact["provenance"]!;
            int limit = role switch
            {
                "source_context" or "sink_context" or "anchor_context" => 1536,
                "caller_context" => 512, "caller_bridge_context" => 384,
                "helper_definition_context" when Str(provenance["resolution"]) == "ast" => 512,
                "configuration_context" or "feature_gate_policy_context" or "framework_context" => 768,
                _ when Str(fact["evidence_id"])?.StartsWith("ev-", StringComparison.Ordinal) == true => 1536,
                _ => 0
            };
            if (limit > 0 && bytes <= limit && retained + bytes <= 2048) { retained += bytes; continue; }
            fact["excerpt"] = "";
            string engine = Str(provenance["engine"])!;
            if (!engine.Contains("location-only", StringComparison.Ordinal)) provenance["engine"] = engine + "; location-only review lead";
        }
    }
}
