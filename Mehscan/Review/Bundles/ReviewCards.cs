using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonNode? Copy(JsonNode? item) => item?.DeepClone();
    private static IEnumerable<JsonObject> Objects(JsonNode? array) =>
        array is JsonArray a ? a.Select(x => x as JsonObject ?? throw new InvalidDataException("Expected review object")) : [];
    private static string? Str(JsonNode? value) => (string?)value;
    private static ulong? Num(JsonNode? value) => value?.GetValue<ulong>();
    private static bool Flag(JsonNode? value) => (bool?)value == true;
    private static JsonArray MapObjects(IEnumerable<JsonObject> values) => new(values.Cast<JsonNode?>().ToArray());
    private static JsonObject Pick(JsonNode? from, params ReadOnlySpan<string> keys)
    {
        var result = new JsonObject();
        foreach (string key in keys) result[key] = Copy(from?[key]);
        return result;
    }

    public static JsonObject View(string path, string? reviewId)
    {
        var bundle = Request(path);
        string[] ids = Strings(bundle, "review_ids");
        if (reviewId != null && !ids.Contains(reviewId)) throw new InvalidDataException($"Review ID '{reviewId}' is not in this bundle");
        var reviews = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var review in Array(bundle, "reviews")) reviews.TryAdd(Text(review, "id"), review);
        bool isPath = Text(bundle, "review_kind") == "security_path";
        string fingerprint = Text(bundle, "bundle_fingerprint");
        var category = JsonObject.Create(Field(bundle, "category"))!;
        var books = JsonObject.Create(Field(bundle, "review_playbooks"))!;
        try
        {
            JsonObject Card(string id)
            {
                if (!reviews.TryGetValue(id, out var review)) throw new InvalidDataException($"Review {id} is missing from bundle payload");
                return ReviewCard(JsonObject.Create(review)!, id, SelectedAnchor(review, isPath), fingerprint, category, books[id]);
            }
            var output = reviewId == null ? Sweep(fingerprint, ids.Select(Card)) : Card(reviewId);
            MakePortable(output);
            return output;
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException or OverflowException)
        { throw new InvalidDataException($"Invalid saved review data: {e.Message}", e); }
    }

    internal static void MakePortable(JsonNode? value)
    {
        if (value is JsonArray array)
        {
            foreach (var item in array) MakePortable(item);
        }
        else if (value is JsonObject obj)
        {
            bool route = obj.ContainsKey("method") && obj.ContainsKey("access");
            foreach (var (key, child) in obj)
            {
                if (!route && key is "path" or "uri" && child is JsonValue v && v.TryGetValue<string>(out var path) && Absolute(path))
                    throw new InvalidDataException($"Refusing to serialize absolute artifact location '{path}'");
                MakePortable(child);
            }
            foreach (string key in new[] { "root", "scanRoot" })
                if (obj[key] is JsonValue v && v.TryGetValue<string>(out var path) && Absolute(path)) obj[key] = ".";
        }
        static bool Absolute(string path) => Path.IsPathRooted(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] is '/' or '\\';
    }

    private static JsonObject ReviewCard(JsonObject review, string id, string selected, string fingerprint, JsonObject category, JsonNode? book)
    {
        var anchor = Objects(review["evidence"]).FirstOrDefault(e => Str(e["id"]) == selected) ??
            review["candidate"]?["sink"] as JsonObject ?? throw new InvalidDataException($"Missing selected anchor {selected}");
        var facts = Objects(review["facts"]).ToArray();
        var context = LocationContext(facts, anchor, false);
        var location = BriefLocation(anchor["location"]);
        var steps = new JsonArray();
        foreach (var step in Objects(review["candidate"]?["steps"]))
        {
            var compact = Pick(step, "kind", "symbol", "evidence_id");
            compact["location"] = BriefLocation(step["location"]);
            var window = LocationContext(facts, step, true);
            if (window != null && Num(step["location"]?["end"]?["line"]) > Num(window["location"]?["end_line"])) window["truncated"] = true;
            compact["context"] = window;
            steps.Add((JsonNode)compact);
        }

        var roles = Objects(anchor["context"]?["operand_facts"]).ToArray();
        var lookups = SuggestedLookups(review, anchor, roles);
        var truncation = Copy(review["truncation"]) as JsonObject ?? new JsonObject { ["occurred"] = false, ["decision_critical"] = false };
        if (truncation["roles"] is JsonArray { Count: 0 }) truncation.Remove("roles");
        foreach (var step in Objects(steps)) CheckWindow(step["context"], step["location"], "path_step_context");
        CheckWindow(context, location, "selected_anchor_context");
        void CheckWindow(JsonNode? window, JsonNode? where, string role)
        {
            if (window != null && !Flag(window["truncated"])) return;
            truncation["occurred"] = true;
            truncation["decision_critical"] = true;
            var clipped = (JsonArray)(truncation["roles"] ??= new JsonArray());
            if (!clipped.Any(x => Str(x) == role)) clipped.Add((JsonNode)role);
            lookups.Insert(0, Lookup(where?["path"], Num(where?["start_line"]) ?? 1, Num(where?["end_line"]) ?? 1,
                "Inspect missing or clipped operation/path context before relying on this relationship."));
        }
        var compactAnchor = Pick(anchor, "id", "rule_id", "kind", "capability");
        compactAnchor["location"] = location;
        compactAnchor["captures"] = anchor["captures"] is JsonObject { Count: > 0 } captures
            ? new JsonObject(captures.Select(pair => KeyValuePair.Create(pair.Key, (JsonNode?)(Str(pair.Value?["text"]) ?? "")))) : null;
        var front = facts.Any(f => Str(f["role"])?.StartsWith("frontend_", StringComparison.Ordinal) == true);
        var decision = new JsonObject();
        foreach (string key in new[] { "established", "effective_controls", "unresolved" })
            if (review["decision_facts"]?[key] is JsonArray { Count: > 0 } values) decision[key] = values.DeepClone();
        var card = new JsonObject
        {
            ["bundle_fingerprint"] = fingerprint, ["review_id"] = id, ["selected_anchor_id"] = selected,
            ["category"] = Copy(category), ["playbook"] = Copy(book), ["decision_facts"] = decision,
            ["security_question"] = Copy(review["review_basis"]?["security_question"]), ["relationship"] = Copy(review["review_basis"]?["relationship"]),
            ["operand_facts"] = MapObjects(roles.Select(f => Pick(f, "role", "kind", "location", "value", "remaining_checks"))),
            ["anchor"] = compactAnchor, ["source_context"] = context, ["path_steps"] = steps, ["truncation"] = truncation,
            ["suggested_lookups"] = MapObjects(lookups.Where((l, i) => i == 0 || !JsonNode.DeepEquals(l, lookups[i - 1])).Take(2)),
            ["helper_context"] = HelperContexts(review, facts, selected),
            ["frontend_context"] = MapObjects(facts.Where(f => front && (Str(f["role"])?.StartsWith("frontend_", StringComparison.Ordinal) == true ||
                Str(f["role"]) == "helper_definition_context")).Select(f => FactLocation(f, "excerpt"))),
            ["application_context"] = MapObjects(facts.Where(f => Str(f["role"]) is "application_policy_context" or "inherited_policy_context")
                .Select(f => FactLocation(f, "symbol"))),
            ["nearby_locations"] = MapObjects(facts.Where(f => Str(f["role"]) != "framework_context" && f["location"]?["path"] != null &&
                Str(f["location"]?["path"]) != Str(location["path"])).Take(2).Select(f => FactLocation(f, "symbol")))
        };
        var openQuestions = Words(review, "open_questions").Except(Words(decision, "unresolved"), StringComparer.Ordinal).ToArray();
        if (openQuestions.Length > 0) card["open_questions"] = JsonStrings(openQuestions);
        var dependencies = anchor["context"]?["configuration_dependencies"] as JsonArray;
        var availability = anchor["context"]?["availability"];
        if (availability != null && (dependencies is { Count: > 0 } ||
            Str(anchor["rule_id"])?.StartsWith("rust-", StringComparison.Ordinal) == true && Str(availability["state"]) != "always"))
            card["source_configuration"] = new JsonObject { ["availability"] = Copy(availability), ["dependencies"] = Copy(dependencies) ?? new JsonArray() };
        return card;
    }

    private static JsonObject FactLocation(JsonNode fact, string field)
    {
        var item = Pick(fact, "role", field);
        item["location"] = BriefLocation(fact["location"]);
        return item;
    }

    private static JsonObject Lookup(JsonNode? path, ulong start, ulong end, string purpose) => new()
    {
        ["operation"] = "source", ["arguments"] = new JsonObject { ["path"] = Copy(path),
            ["start-line"] = start.ToString(CultureInfo.InvariantCulture), ["end-line"] = end.ToString(CultureInfo.InvariantCulture) }, ["purpose"] = purpose
    };

    private static List<JsonObject> SuggestedLookups(JsonObject review, JsonObject anchor, JsonObject[] facts)
    {
        var lookups = Objects(review["investigation"]?["lookup_requests"]).Take(2).Select(l => Pick(l, "operation", "arguments", "purpose")).ToList();
        var target = facts.FirstOrDefault(f => Str(f["kind"]) is "fixed_code_relative_path" or "repository_code_target");
        if (target?["value"] != null)
            lookups = [Lookup(target["value"], 1, 40, "Inspect the repository target and content-generation boundary; source-defined defaults may differ at runtime.")];
        var fact = facts.Where(f => Str(f["kind"]) is "operand_boundary" or "local_operand_origin").MinBy(f =>
        {
            string role = Str(f["role"]) ?? "";
            return (anchor["captures"]?[role] != null ? 0 : role is "receiver" or "sink" ? 2 : 1, Str(f["kind"]) != "operand_boundary");
        });
        if (fact?["location"] is {} loc && loc["path"] != null && Num(loc["start"]?["line"]) is {} line && Num(loc["end"]?["line"]) is {} end)
        {
            lookups.Insert(0, Lookup(loc["path"], line <= 4 ? 1 : line - 3, Math.Min(Add(end, 5), Add(line, 40)),
                $"Inspect the {Str(fact["role"]) ?? "operand"} initializer or intervening write/reference; reaching value and control flow remain unproved."));
            if (lookups.Count > 2) lookups.RemoveRange(2, lookups.Count - 2);
        }
        return lookups;
    }

    private static ulong Add(ulong a, ulong b) => ulong.MaxValue - a < b ? ulong.MaxValue : a + b;
}
