using System.Text;
using System.Text.Json.Nodes;
using System.Text.Unicode;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject BriefLocation(JsonNode? location) => new()
    {
        ["path"] = Copy(location?["path"]), ["start_line"] = Copy(location?["start"]?["line"]), ["end_line"] = Copy(location?["end"]?["line"])
    };

    private static JsonObject ExactLocation(JsonNode? location)
    {
        var result = BriefLocation(location);
        foreach (string boundary in new[] { "start", "end" })
        {
            result[boundary + "_column"] = Copy(location?[boundary]?["column"]);
            result[boundary + "_byte_offset"] = Copy(location?[boundary]?["byte_offset"]);
        }
        return result;
    }

    private static string[] SourceLines(string excerpt)
    {
        if (excerpt.Length == 0) return [];
        string[] lines = excerpt.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        return lines[^1].Length == 0 ? lines[..^1] : lines;
    }

    private static bool Covers(ulong first, int count, ulong line) => line >= first && line - first < (ulong)count;

    private static JsonObject? LocationContext(JsonObject[] facts, JsonObject anchor, bool pathStep)
    {
        var loc = anchor["location"];
        if (Str(loc?["path"]) is not {} path || Num(loc?["start"]?["line"]) is not {} line) return null;
        if (ExactContext(facts, anchor, loc!, path) is {} exact) return exact;
        ulong center = line;
        if (anchor["captures"] is JsonObject captures)
            foreach (var (_, capture) in captures.OrderBy(p => p.Key, ChangedSnapshot.PathOrder))
                if (Str(capture?["location"]?["path"]) == path && Num(capture?["location"]?["start"]?["line"]) is {} value)
                { center = value; break; }

        JsonObject? best = null;
        string[] lines = [];
        ulong first = 1;
        int rank = int.MaxValue;
        foreach (var fact in facts)
        {
            string? role = Str(fact["role"]);
            if (role is not ("source_context" or "sink_context") && !(pathStep && role is "intermediate_context" or "protection_context" or "ineffective_protection_context")) continue;
            if (Str(fact["location"]?["path"]) != path || Str(fact["excerpt"]) is not { Length: > 0 } text) continue;
            var candidate = SourceLines(text);
            ulong start = Num(fact["location"]?["start"]?["line"]) ?? 1;
            int score = (Covers(start, candidate.Length, line) ? 0 : 4) + (Covers(start, candidate.Length, center) ? 0 : 2) +
                (role == "source_context" ? 0 : 1);
            if (score >= rank) continue;
            (best, lines, first, rank) = (fact, candidate, start, score);
            if (score == 0) break;
        }
        if (best == null || lines.Length == 0) return null;
        ulong desired = Covers(first, lines.Length, center) ? center : line;
        int offset = (int)Math.Min(desired >= first ? desired - first : 0, (ulong)lines.Length - 1);
        int from = Math.Max(0, offset - 2), to = (int)Math.Min(lines.Length, (long)offset + 5);
        string full = string.Join("\n", lines, from, to - from);
        int utf16Length = 0, scalars = 0;
        foreach (Rune rune in full.EnumerateRunes())
        {
            if (scalars++ == 700) break;
            utf16Length += rune.Utf16SequenceLength;
        }
        string excerpt = full[..utf16Length];
        ulong firstLine = Add(first, (ulong)from);
        return new()
        {
            ["evidence_id"] = Copy(best["evidence_id"]), ["excerpt"] = excerpt,
            ["location"] = new JsonObject { ["path"] = path, ["start_line"] = firstLine,
                ["end_line"] = Add(firstLine, (ulong)Math.Max(0, SourceLines(excerpt).Length - 1)) },
            ["truncated"] = excerpt.Length < full.Length || !Covers(first, lines.Length, line) || Num(loc?["end"]?["line"]) >= Add(first, (ulong)to)
        };
    }

    private static JsonObject? ExactContext(JsonObject[] facts, JsonObject anchor, JsonNode location, string path)
    {
        if (Num(location["start"]?["byte_offset"]) is not {} start || Num(location["end"]?["byte_offset"]) is not {} end) return null;
        if (end > start && end - start <= 1536 && anchor["tags"] is JsonArray tags && tags.Any(tag => Str(tag) == "review-admission-marker"))
            foreach (var fact in facts)
            {
                var outer = fact["location"];
                if (Str(fact["role"]) != "source_context" || Str(outer?["path"]) != path || Str(fact["excerpt"]) is not {} text ||
                    Num(outer?["start"]?["byte_offset"]) is not {} lo || Num(outer?["end"]?["byte_offset"]) is not {} hi ||
                    lo > start || hi < end || hi - lo != (ulong)Encoding.UTF8.GetByteCount(text)) continue;
                var slice = Encoding.UTF8.GetBytes(text).AsSpan((int)(start - lo), (int)(end - start));
                if (Utf8.IsValid(slice)) return ExactWindow(anchor["id"], location, Encoding.UTF8.GetString(slice));
            }
        string? role = Str(anchor["capability"]) switch { "resource_access" => "resource_operation", "outbound_network_request" => "outbound_operation", _ => null };
        if (role == null) return null;
        var operation = Objects(anchor["context"]?["operand_facts"]).FirstOrDefault(f =>
            Str(f["kind"]) == "query_structure" && Str(f["value"]) == "local_callable_context" && Str(f["role"]) == role && Str(f["location"]?["path"]) == path);
        if (operation?["location"] is not {} enclosing) return null;
        var captured = facts.FirstOrDefault(f => Str(f["role"]) == "source_context" && JsonNode.DeepEquals(f["location"], enclosing) &&
            Str(f["excerpt"]) is { Length: > 0 } text && Encoding.UTF8.GetByteCount(text) <= 1536);
        if (captured != null && Num(enclosing["start"]?["byte_offset"]) is {} begin && Num(enclosing["end"]?["byte_offset"]) is {} last &&
            begin <= start && last >= end && last >= begin && Str(captured["excerpt"]) is {} excerpt && last - begin == (ulong)Encoding.UTF8.GetByteCount(excerpt))
            return ExactWindow(captured["evidence_id"], enclosing, excerpt);
        return null;
    }

    private static JsonObject ExactWindow(JsonNode? id, JsonNode location, string text) => new()
    { ["evidence_id"] = Copy(id), ["location"] = ExactLocation(location), ["excerpt"] = text, ["truncated"] = false };

    private static JsonArray HelperContexts(JsonObject review, JsonObject[] facts, string anchorId)
    {
        var result = new JsonArray();
        bool Clipped(JsonObject f)
        {
            var loc = f["location"];
            return Flag(review["truncation"]?["occurred"]) || Num(loc?["start"]?["byte_offset"]) is not {} start ||
                Num(loc?["end"]?["byte_offset"]) is not {} end || end < start || end - start != (ulong)Encoding.UTF8.GetByteCount(Str(f["excerpt"])!);
        }
        JsonObject Helper(JsonObject f, bool truncated)
        {
            var h = Pick(f, "role", "symbol", "excerpt");
            h["location"] = ExactLocation(f["location"]);
            h["truncated"] = truncated;
            return h;
        }
        var present = facts.Where(f => Str(f["excerpt"]) is { Length: > 0 }).ToArray();
        foreach (var f in present.Where(f => Str(f["role"]) == "imported_member_definition_context").Take(6))
        {
            var h = Helper(f, false);
            h["provenance"] = Copy(f["provenance"]);
            result.Add((JsonNode)h);
        }
        foreach (var f in present.Where(f => Str(f["evidence_id"]) == anchorId &&
            Str(f["role"]) is "captured_definition_context" or "rust_dependency_definition_context").Take(Str(review["language"]) == "rust" ? 8 : 1))
            result.Add((JsonNode)Helper(f, Clipped(f)));
        if (Str(review["language"]) == "php")
            foreach (var fact in present.Where(f => Str(f["role"]) is "php_model_authorization_context" or
                "php_form_request_authorization_context" or "php_model_persistence_context").Take(8))
                result.Add((JsonNode)Helper(fact, Clipped(fact)));
        if (Str(review["language"]) != "python") return result;
        foreach (var f in present)
        {
            string role = Str(f["role"]) ?? "";
            if (role != "python_permission_helper_context" && !role.StartsWith("python_orm_", StringComparison.Ordinal) &&
                !role.StartsWith("python_mutation_", StringComparison.Ordinal) && !role.StartsWith("python_queryset_", StringComparison.Ordinal) &&
                !role.StartsWith("python_sql_", StringComparison.Ordinal) &&
                role is not ("python_route_registration_context" or "python_template_context" or "python_credential_source_context")) continue;
            if (Str(f["evidence_id"]) is {} id && id != anchorId && !id.StartsWith("fact-artifact-", StringComparison.Ordinal)) continue;
            var h = Helper(f, Clipped(f));
            h["evidence_id"] = Copy(f["evidence_id"]);
            h["provenance"] = Copy(f["provenance"]);
            h["verified"] = false;
            result.Add((JsonNode)h);
        }
        return result;
    }
}
