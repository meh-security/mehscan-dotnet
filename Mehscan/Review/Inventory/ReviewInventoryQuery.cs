using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal readonly record struct InventoryQuery(
    string? Selection = null, string? Grouping = null, string? OperandKind = null,
    string? Capability = null, string? PathPrefix = null, string? Cwe = null, string? Contract = null,
    string? Ledger = null, ulong Offset = 0, ulong? Limit = null);

internal static partial class ReviewBundles
{
    private sealed record Ledger(Dictionary<string, string> Reviewed, HashSet<string> Reopen);

    private static Ledger LoadLedger(string path, JsonObject inventory, JsonObject[] entries)
    {
        var value = Read(path);
        if (value.ValueKind != JsonValueKind.Object || value.EnumerateObject().Any(p => p.Name is not
            ("schema_version" or "source_fingerprint" or "input_fingerprint" or "inventory_count" or "reviewed" or "conflicts")))
            throw new InvalidDataException("Invalid review ledger fields");
        if (Text(value, "schema_version") != "2" || Text(value, "source_fingerprint") != Str(inventory["source_fingerprint"]) ||
            Text(value, "input_fingerprint") != Str(inventory["input_fingerprint"]) || Number(value, "inventory_count") != (ulong)entries.Length)
            throw new InvalidDataException("review ledger does not match this inventory; rebuild it");
        var known = entries.Select(e => Str(e["review_id"])).ToHashSet(StringComparer.Ordinal);
        var reviewed = new Dictionary<string, string>(StringComparer.Ordinal);
        var reopen = Strings(value, "conflicts").ToHashSet(StringComparer.Ordinal);
        if (reopen.Any(id => !known.Contains(id))) throw new InvalidDataException("Unknown review ledger conflict");
        foreach (var prop in Typed(value, "reviewed", JsonValueKind.Object).EnumerateObject())
        {
            if (!known.Contains(prop.Name) || reopen.Contains(prop.Name) || prop.Value.ValueKind != JsonValueKind.String ||
                prop.Value.GetString() is not ("issue" or "not_issue" or "needs_review"))
                throw new InvalidDataException("review ledger contains unknown IDs or invalid decisions");
            string decision = prop.Value.GetString()!;
            reviewed.Add(prop.Name, decision);
            if (decision != "not_issue") reopen.Add(prop.Name);
        }
        return new(reviewed, reopen);
    }

    private static IEnumerable<(string Key, string Kind, string Value)> Contracts(JsonObject entry) =>
        Objects(entry["operand_facts"]).Select(Contract).OfType<(string Kind, string Value)>()
            .Distinct().Select(c => (Key: c.Kind + ":" + c.Value, c.Kind, c.Value)).OrderBy(c => c.Key, ChangedSnapshot.PathOrder);

    public static JsonObject InventoryList(string directory, InventoryQuery query)
    {
        string selection = query.Selection ?? "all";
        if (selection is not ("all" or "value" or "comprehensive" or "excluded" or "deferred")) throw new ArgumentException("Invalid --selection");
        string? grouping = query.Grouping, operand = query.OperandKind;
        if (grouping is not (null or "contract" or "implementation")) throw new ArgumentException("Invalid --group-by");
        if (operand is not (null or "fixed_code_relative_path" or "fixed_filesystem_path" or "temporary_filesystem_path" or
            "immutable_filesystem_operand" or "encoded_html_operand" or "shared_outbound_destination" or "shared_filesystem_producer" or
            "configured_root_path" or "repository_code_target" or "output_context" or "encoding_call" or "local_operand_origin" or
            "operand_boundary" or "query_structure" or "process_shell_mode" or "native_operand_declaration" or "prepared_statement_use" or
            "semantic_identity" or "semantic_definition" or "receiver_reference" or "local_call_argument" or "unclassified" or "browser_request_context"))
            throw new ArgumentException("Invalid --operand-kind");
        ulong offset = query.Offset;
        int limit = (int)Math.Min(200, query.Limit ?? 50);
        var input = Read(Path.Combine(directory, "inventory.json"));
        if (Text(input, "schema_version") != "38") throw new InvalidDataException("unsupported review inventory version; regenerate it");
        var inventory = JsonObject.Create(input)!;
        if (inventory["entries"] is not JsonArray items) throw new InvalidDataException("inventory entries are missing");
        var entries = Objects(items).ToArray();
        try
        {
            var ledger = query.Ledger is {} path ? LoadLedger(path, inventory, entries) : null;
            var surfaces = entries.Where(e => Str(e["review_id"]) is {} id && ledger?.Reopen.Contains(id) == true)
                .Select(e => (Str(e["path"]), Str(e["rule_id"]))).ToHashSet();
            bool Reopened(JsonObject e) => Str(e["value_hint"]?["reason"]) is "php_relationship_research" or "medium_impact_relationship" &&
                surfaces.Contains((Str(e["path"]), Str(e["rule_id"]))) ||
                Str(e["value_hint"]?["depends_on"]) is {} id && ledger?.Reopen.Contains(id) == true;
            string? capability = query.Capability, prefix = query.PathPrefix, cwe = query.Cwe, contract = query.Contract;
            bool Match(JsonObject e)
            {
                if (ledger != null && (Str(e["review_id"]) is not {} id || ledger.Reviewed.ContainsKey(id))) return false;
                if (capability != null && Str(e["capability"]) != capability) return false;
                if (prefix != null && Str(e["path"])?.StartsWith(prefix, StringComparison.Ordinal) != true) return false;
                if (cwe != null && !(e["cwe_candidates"] is JsonArray cwes && cwes.Any(v => Str(v) == cwe))) return false;
                if (contract != null && !Contracts(e).Any(c => c.Key == contract)) return false;
                if (operand == "unclassified") return e["operand_facts"] is not JsonArray { Count: > 0 };
                return operand == null || Objects(e["operand_facts"]).Any(f => Str(f["kind"]) == operand);
            }
            var matched = new List<JsonObject>();
            var dependencies = new SortedSet<string>(ChangedSnapshot.PathOrder);
            int scope = 0, reopened = 0, deferred = 0;
            foreach (var e in entries.Where(Match))
            {
                scope++;
                bool active = Reopened(e);
                bool held = e["value_hint"] != null && !active;
                if (active) reopened++;
                if (held) deferred++;
                if (Str(e["value_hint"]?["depends_on"]) is {} dependency && ledger?.Reviewed.ContainsKey(dependency) != true)
                    dependencies.Add(dependency);
                if (selection switch { "value" => !held, "deferred" => held, "comprehensive" => e["comprehensive_exclusion"] == null,
                    "excluded" => e["comprehensive_exclusion"] != null, _ => true }) matched.Add(e);
            }
            var report = grouping switch
            {
                "contract" => ContractQueue(matched, inventory, offset, limit),
                "implementation" => ImplementationQueue(matched, inventory, offset, limit),
                _ => new JsonObject
                {
                    ["matching_count"] = matched.Count, ["reviewed_count"] = ledger?.Reviewed.Count ?? 0, ["offset"] = offset,
                    ["entries"] = MapObjects(Page(matched, offset, limit).Select(e => (JsonObject)e.DeepClone()))
                }
            };
            report["selection"] = selection;
            report["scope_count"] = scope;
            report["deferred_count"] = deferred;
            report["reopened_count"] = reopened;
            report["dependency_review_ids"] = JsonStrings(dependencies);
            MakePortable(report);
            return report;
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException)
        { throw new InvalidDataException($"Invalid inventory data: {e.Message}", e); }
    }

    private static IEnumerable<T> Page<T>(List<T> items, ulong offset, int limit) =>
        offset >= (ulong)items.Count ? [] : items.Skip((int)offset).Take(limit);

    private static JsonObject Queue(IEnumerable<JsonObject> page, int totalGroups, JsonObject inventory, int matching, ulong offset)
    {
        var items = MapObjects(page);
        ulong next = Add(offset, (ulong)items.Count);
        return new()
        {
            ["source_fingerprint"] = Copy(inventory["source_fingerprint"]), ["matching_review_count"] = matching,
            ["groups"] = items, ["offset"] = offset, ["returned_count"] = items.Count, ["next_offset"] = next < (ulong)totalGroups ? next : null
        };
    }

    private static JsonObject ContractQueue(List<JsonObject> entries, JsonObject inventory, ulong offset, int limit)
    {
        var byKey = new Dictionary<string, (string Kind, string Value, List<JsonObject> Entries)>(StringComparer.Ordinal);
        int ungrouped = 0;
        foreach (var e in entries)
        {
            bool any = false;
            foreach (var (key, kind, value) in Contracts(e))
            {
                if (!byKey.TryGetValue(key, out var group)) byKey.Add(key, group = (kind, value, []));
                group.Entries.Add(e);
                any = true;
            }
            if (!any) ungrouped++;
        }
        var groups = byKey.OrderByDescending(p => p.Value.Entries.Count).ThenBy(p => p.Key, ChangedSnapshot.PathOrder).ToList();
        var page = Page(groups, offset, limit).Select(p =>
        {
            var (kind, value, members) = p.Value;
            return new JsonObject
            {
                ["contract"] = p.Key, ["kind"] = kind, ["value"] = value, ["review_count"] = members.Count,
                ["review_ids"] = new JsonArray(members.Select(e => Copy(e["review_id"])).ToArray()),
                ["members"] = MapObjects(members.Select(e => Pick(e, "review_id", "path", "line", "symbol", "capability", "evidence_strength"))),
                ["file_count"] = members.Select(e => Str(e["path"])).OfType<string>().Distinct().Count(),
                ["verified"] = false, ["checks"] = JsonStrings(ContractChecks(kind))
            };
        });
        var result = Queue(page, groups.Count, inventory, entries.Count, offset);
        result["grouped_review_count"] = entries.Count - ungrouped;
        result["ungrouped_review_count"] = ungrouped;
        result["contract_count"] = groups.Count;
        return result;
    }

    private static JsonNode? OperationLocation(JsonObject entry)
    {
        if (Num(entry["line"]) is not > 0) return null;
        JsonNode? found = null;
        foreach (var fact in Objects(entry["operand_facts"]))
        {
            var loc = fact["location"];
            if (Str(fact["kind"]) != "query_structure" || Str(fact["value"]) != "local_callable_context" ||
                Str(fact["role"]) is not ("resource_operation" or "outbound_operation" or "query_operation" or "template_operation") ||
                Str(loc?["path"]) is not {} path || path != Str(entry["path"]) ||
                Num(loc?["start"]?["byte_offset"]) is not {} start || !(Num(loc?["end"]?["byte_offset"]) > start) ||
                Num(loc?["start"]?["line"]) is not > 0 || !(Num(loc?["start"]?["line"]) <= Num(entry["line"]) &&
                Num(entry["line"]) <= Num(loc?["end"]?["line"]))) continue;
            if (found != null && !JsonNode.DeepEquals(found, loc)) return null;
            found = loc;
        }
        return found;
    }

    private static JsonObject ImplementationQueue(List<JsonObject> entries, JsonObject inventory, ulong offset, int limit)
    {
        var order = ChangedSnapshot.PathOrder;
        var groups = entries.Select(e =>
        {
            var write = Objects(e["operand_facts"]).FirstOrDefault(fact =>
                Str(fact["role"]) == PhpDocument.ModelWriteImplementation && Str(fact["location"]?["path"]) == Str(e["path"]))?["location"];
            return (Entry: e, Loc: write ?? OperationLocation(e), ModelWrite: write != null);
        }).GroupBy(row =>
            (Path: Str(row.Entry["path"]), Symbol: row.Loc == null ? Str(row.Entry["symbol"]) : null,
             Start: Num(row.Loc?["start"]?["byte_offset"]), End: Num(row.Loc?["end"]?["byte_offset"]),
             Capability: Str(row.Entry["capability"]), row.ModelWrite, Cwes: row.ModelWrite ? null : row.Entry["cwe_candidates"]?.ToJsonString()))
            .Select(group => group.OrderBy(row => Num(row.Entry["line"]))
                .ThenBy(row => Str(row.Entry["review_id"]) ?? "", order).ToArray())
            .OrderByDescending(rows => rows.Length).ThenBy(rows => Str(rows[0].Entry["path"]) ?? "", order)
            .ThenBy(rows => Str(rows[0].Entry["review_id"]) ?? "", order).ToList();
        var totals = new JsonObject();
        foreach (var group in groups.GroupBy(rows => Str(rows[0].Entry["capability"]) ?? "unknown"))
            totals[group.Key] = new JsonObject { ["review_count"] = group.Sum(rows => rows.Length), ["implementation_count"] = group.Count() };
        var page = Page(groups, offset, limit).Select(rows =>
        {
            var (first, loc, modelWrite) = rows[0];
            var result = Pick(first, "path", "symbol", "capability", "cwe_candidates");
            if (modelWrite)
                result["cwe_candidates"] = JsonStrings(rows.SelectMany(row => Words(row.Entry, "cwe_candidates")).Distinct().Order(order));
            result["grouping_basis"] = modelWrite ? "model_write" : loc == null ? "source_label" : "callable_range";
            result["source_location"] = Copy(loc);
            result["review_count"] = rows.Length;
            result["verified"] = false;
            result["representative_review_id"] = Copy(first["review_id"]);
            result["review_ids"] = new JsonArray(rows.Select(row => Copy(row.Entry["review_id"])).ToArray());
            result["contracts"] = JsonStrings(rows.SelectMany(row => Contracts(row.Entry)).Select(c => c.Key).Distinct().Order(order));
            result["checks"] = JsonStrings(["shared_implementation_and_producer", "per_site_operand_context_guards_and_effects"]);
            return result;
        });
        var report = Queue(page, groups.Count, inventory, entries.Count, offset);
        report["implementation_count"] = groups.Count;
        report["grouping"] = "source_neighborhood";
        report["by_capability"] = totals;
        return report;
    }
}
