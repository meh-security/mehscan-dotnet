using System.Collections.Frozen;
using System.Numerics;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan.Reporting;

// Compile the admitted-report wire contract once. JSON export retains native
// decision records. The other formats validate those records without building
// a second copy of their evidence and source ranges.
internal static class FindingContract
{
    internal static readonly Lazy<FrozenDictionary<string, int>> FamilyOrder = new(() =>
    {
        using var stream = typeof(FindingContract).Assembly.GetManifestResourceStream("finding-report.schema.json")!;
        using var doc = JsonDocument.Parse(stream);
        return doc.RootElement.GetProperty("$defs").GetProperty("Capability").GetProperty("enum").EnumerateArray()
            .Select((value, i) => (Name: value.GetString()!, Index: i)).ToFrozenDictionary(v => v.Name, v => v.Index, StringComparer.Ordinal);
    });

    private delegate JsonNode? Reader(JsonElement input, bool retain);
    private sealed record Member(string Name, int Index, Reader Read, JsonElement Default, bool OmitDefault);

    private static readonly Lazy<FrozenDictionary<string, Reader>> ReportReaders = new(() => Load(false));
    private static readonly Lazy<FrozenDictionary<string, Reader>> ReviewReaders = new(() => Load(true));

    private static readonly Lazy<FrozenDictionary<string, Reader>> InventoryReaders = new(() => Load(true, true));

    internal static JsonObject ReadInventory(JsonElement document, string type = "ReviewInventory") => InventoryReaders.Value[type](document, true)!.AsObject();

    public static JsonObject Read(JsonElement document, bool retainDecisions) =>
        ReportReaders.Value[retainDecisions ? "FindingReport" : "ProjectedReport"](document, true)!.AsObject();

    internal static JsonObject ReadReview(JsonElement document, string type) => ReviewReaders.Value[type](document, true)!.AsObject();

    private static FrozenDictionary<string, Reader> Load(bool wireOrder, bool inventory = false)
    {
        using var stream = typeof(FindingContract).Assembly.GetManifestResourceStream("finding-report.schema.json")!;
        using var document = JsonDocument.Parse(stream);
        var defs = document.RootElement.GetProperty("$defs");
        var readers = new Dictionary<string, Reader>(StringComparer.Ordinal);
        foreach (var entry in defs.EnumerateObject()) readers.Add(entry.Name, Compile(entry.Value));
        if (wireOrder)
        {
            using var bundles = typeof(FindingContract).Assembly.GetManifestResourceStream("review-bundle.schema.json")!;
            using var contracts = JsonDocument.Parse(bundles);
            foreach (var entry in contracts.RootElement.GetProperty("$defs").EnumerateObject()) readers.Add(entry.Name, Compile(entry.Value));
        }
        else readers.Add("ProjectedReport", Record(defs.GetProperty("FindingReport"), skipDecisions: true));
        if (inventory)
        {
            using var input = typeof(FindingContract).Assembly.GetManifestResourceStream("review-inventory.schema.json")!;
            using var contracts = JsonDocument.Parse(input);
            foreach (var entry in contracts.RootElement.GetProperty("$defs").EnumerateObject()) readers.Add(entry.Name, Compile(entry.Value));
        }
        return readers.ToFrozenDictionary(StringComparer.Ordinal);

        Reader Compile(JsonElement schema)
        {
            if (schema.TryGetProperty("$ref", out var reference))
            {
                string name = reference.GetString()!.Split('/')[^1];
                // A named reference can be recursive through a literal array or map.
                return (value, retain) => readers[name](value, retain);
            }
            if (schema.TryGetProperty("anyOf", out var nullable))
            {
                var underlying = Compile(nullable[0]);
                return (value, retain) => value.ValueKind == JsonValueKind.Null ? null : underlying(value, retain);
            }
            if (schema.TryGetProperty("oneOf", out var variants))
            {
                var byKind = variants.EnumerateArray().ToFrozenDictionary(
                    v => v.GetProperty("properties").GetProperty("kind").GetProperty("const").GetString()!,
                    v => Record(v), StringComparer.Ordinal);
                return (value, retain) =>
                    value.ValueKind == JsonValueKind.Object && value.TryGetProperty("kind", out var tag) && tag.ValueKind == JsonValueKind.String &&
                    byKind.TryGetValue(tag.GetString()!, out var selected) ? selected(value, retain) : throw Invalid("tagged value");
            }
            if (schema.TryGetProperty("enum", out var choices))
            {
                var values = choices.EnumerateArray().Select(c => c.GetString()!).ToFrozenSet(StringComparer.Ordinal);
                return (value, retain) => value.ValueKind == JsonValueKind.String && values.TryGetValue(value.GetString()!, out var name)
                    ? retain ? name : null : throw Invalid("enum value");
            }
            if (schema.TryGetProperty("const", out var literal))
            {
                string tag = literal.GetString()!;
                return (value, retain) => value.ValueKind == JsonValueKind.String && value.ValueEquals(tag)
                    ? retain ? tag : null : throw Invalid("tag");
            }
            switch (schema.GetProperty("type").GetString())
            {
                case "null": return (value, _) => value.ValueKind == JsonValueKind.Null ? null : throw Invalid("null");
                case "boolean":
                    return (value, retain) => value.ValueKind is JsonValueKind.True or JsonValueKind.False
                        ? retain ? JsonValue.Create(value.GetBoolean()) : null : throw Invalid("boolean");
                case "string":
                    return (value, retain) =>
                    {
                        if (value.ValueKind != JsonValueKind.String) throw Invalid("string");
                        string? decoded = value.GetString();
                        return retain ? decoded : null;
                    };
                case "integer":
                    ulong maximum = schema.GetProperty("maximum").GetUInt64();
                    return (value, retain) => value.ValueKind == JsonValueKind.Number && value.TryGetUInt64(out ulong n) && n <= maximum
                        ? retain ? JsonValue.Create(n) : null : throw Invalid("unsigned integer");
                case "array":
                    var item = Compile(schema.GetProperty("items"));
                    return (value, retain) =>
                    {
                        if (value.ValueKind != JsonValueKind.Array) throw Invalid("array");
                        var array = retain ? new JsonArray() : null;
                        foreach (var entry in value.EnumerateArray())
                        {
                            var node = item(entry, retain);
                            array?.Add(node);
                        }
                        return array;
                    };
                case "object" when schema.TryGetProperty("properties", out _): return Record(schema);
                case "object":
                    var element = Compile(schema.GetProperty("additionalProperties"));
                    bool languageKeys = schema.TryGetProperty("x-key-enum", out var keyType) && keyType.ValueEquals("Language");
                    return (value, retain) =>
                    {
                        if (value.ValueKind != JsonValueKind.Object) throw Invalid("map");
                        var map = retain ? new JsonObject() : null;
                        IEnumerable<JsonProperty> properties = value.EnumerateObject();
                        if (inventory)
                            properties = languageKeys ? properties.OrderBy(p => Enum.TryParse<AstGrep.Language>(p.Name, true, out var lang) ? lang :
                                throw Invalid("language map key")) : properties.OrderBy(p => p.Name, ChangedSnapshot.PathOrder);
                        foreach (var pair in properties)
                        {
                            var node = element(pair.Value, retain);
                            if (map != null) map[pair.Name] = node;
                        }
                        return map;
                    };
                default: throw new InvalidDataException("Unsupported finding contract type");
            }
        }

        Reader Record(JsonElement schema, bool skipDecisions = false)
        {
            var members = schema.GetProperty("properties").EnumerateObject().Select((p, i) =>
            {
                p.Value.TryGetProperty("default", out var fallback);
                return new Member(p.Name, i, Compile(p.Value), fallback.ValueKind == JsonValueKind.Undefined ? default : fallback.Clone(),
                    p.Value.TryGetProperty("x-omit-default", out _));
            }).ToArray();
            if (members.Length > 64) throw new InvalidDataException("Too many fields in finding record contract");
            var byName = members.ToFrozenDictionary(m => m.Name, StringComparer.Ordinal);
            bool strict = schema.TryGetProperty("additionalProperties", out var extra) && extra.ValueKind == JsonValueKind.False;
            ulong mask = members.Length == 64 ? ulong.MaxValue : (1UL << members.Length) - 1;
            return (value, retain) =>
            {
                if (value.ValueKind != JsonValueKind.Object) throw Invalid("object");
                var result = retain ? new JsonObject() : null;
                ulong pending = mask;
                foreach (var pair in value.EnumerateObject())
                {
                    if (!byName.TryGetValue(pair.Name, out var member))
                    {
                        if (strict) throw new InvalidDataException($"Unknown finding report field {pair.Name}");
                        continue;
                    }
                    ulong bit = 1UL << member.Index;
                    if ((pending & bit) == 0) throw new InvalidDataException($"Repeated finding report field {member.Name}");
                    pending ^= bit;
                    bool keep = retain && !(skipDecisions && member.Name == "decision_records");
                    JsonNode? node;
                    try { node = member.Read(pair.Value, keep); }
                    catch (InvalidDataException e) { throw new InvalidDataException($"{member.Name}: {e.Message}", e); }
                    if (keep && !(member.OmitDefault && IsDefault(node, member.Default))) result![member.Name] = node;
                }
                while (pending != 0)
                {
                    var member = members[BitOperations.TrailingZeroCount(pending)];
                    pending &= pending - 1;
                    if (member.Default.ValueKind == JsonValueKind.Undefined) throw new InvalidDataException($"Missing finding report field {member.Name}");
                    if (retain && !member.OmitDefault) result![member.Name] = member.Read(member.Default, true);
                }
                if (!wireOrder || result == null) return result;
                var ordered = new JsonObject();
                foreach (var member in members)
                    if (result.Remove(member.Name, out var valueNode)) ordered[member.Name] = valueNode;
                return ordered;
            };
        }
    }

    private static InvalidDataException Invalid(string expected) => new($"Expected {expected} in finding report");

    private static bool IsDefault(JsonNode? value, JsonElement fallback) => fallback.ValueKind switch
    {
        JsonValueKind.Null => value == null,
        JsonValueKind.Array => value is JsonArray { Count: 0 },
        JsonValueKind.Object when fallback.TryGetProperty("comment", out _) =>
            value is JsonObject { Count: 1 } context && (bool?)context["comment"] == false,
        JsonValueKind.Object => value is JsonObject obj && (fallback.EnumerateObject().Any() ?
            JsonNode.DeepEquals(obj, JsonObject.Create(fallback)) : obj.Count == 0),
        JsonValueKind.False => (bool?)value == false,
        JsonValueKind.String => (string?)value == "",
        JsonValueKind.Number => (ulong?)value == 0,
        _ => false
    };
}
