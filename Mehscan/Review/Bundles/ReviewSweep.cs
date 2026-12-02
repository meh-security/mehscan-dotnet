using System.Globalization;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonArray JsonStrings(IEnumerable<string> items) => new(items.Select(s => (JsonNode?)s).ToArray());
    private static string SourceId(int index) => "source-" + (index + 1).ToString(CultureInfo.InvariantCulture);

    private static JsonObject Sweep(string fingerprint, IEnumerable<JsonObject> input)
    {
        var order = ChangedSnapshot.PathOrder;
        var cards = input.OrderBy(c => Str(c["anchor"]?["location"]?["path"]) ?? "", order)
            .ThenBy(c => Num(c["anchor"]?["location"]?["start_line"])).ThenBy(c => Str(c["review_id"]) ?? "", order).ToList();
        var sources = new SweepSources(cards);
        var contracts = new SortedDictionary<string, JsonObject>(order);
        var questions = new List<JsonObject>();
        foreach (var card in cards)
        {
            var keys = new SortedSet<string>(order);
            foreach (var fact in Objects(card["operand_facts"]))
            {
                if (Contract(fact) is not {} contract) continue;
                string key = contract.Kind + ":" + contract.Value;
                keys.Add(key);
                if (!contracts.ContainsKey(key))
                    contracts.Add(key, new() { ["contract"] = key, ["kind"] = contract.Kind, ["value"] = contract.Value,
                        ["verified"] = false, ["checks"] = JsonStrings(ContractChecks(contract.Kind)) });
            }
            card["contract_keys"] = JsonStrings(keys);
            card["source_context_ids"] = sources.References(card["source_context"] as JsonObject);
            card.Remove("source_context");
            foreach (var step in Objects(card["path_steps"]))
            {
                step["context_ids"] = sources.References(step["context"] as JsonObject);
                step.Remove("context");
            }
            var helpers = Objects(card["helper_context"]).Select(sources.Register).ToArray();
            if (helpers.Length > 0) card["helper_context_ids"] = JsonStrings(helpers);
            card.Remove("helper_context");

            if (card["source_configuration"] is JsonObject config)
            {
                var refs = new List<string>();
                foreach (var dep in Objects(config["dependencies"]))
                {
                    var decl = dep["declaration"];
                    var source = Pick(dep, "source_sha256", "target_path");
                    source["role"] = "source_configuration";
                    source["location"] = ExactLocation(decl?["location"]);
                    source["excerpt"] = Copy(decl?["text"]);
                    source["truncated"] = Flag(dep["truncated"]);
                    string id = sources.Register(source);
                    if (!refs.Contains(id)) refs.Add(id);
                }
                config.Remove("dependencies");
                config["dependency_context_ids"] = JsonStrings(refs);
            }

            var question = new JsonObject();
            foreach (string field in new[] { "category", "playbook", "security_question", "relationship" })
            {
                card.Remove(field, out var node);
                question[field] = node;
            }
            if (card.Remove("open_questions", out var openQuestions)) question["open_questions"] = openQuestions;
            int index = questions.FindIndex(q => JsonNode.DeepEquals(question, q));
            if (index < 0) { index = questions.Count; questions.Add(question); }
            card["question_id"] = "question-" + (index + 1).ToString(CultureInfo.InvariantCulture);
            card.Remove("bundle_fingerprint");
        }
        for (int i = 0; i < questions.Count; i++) questions[i]["id"] = "question-" + (i + 1).ToString(CultureInfo.InvariantCulture);
        return new()
        {
            ["bundle_fingerprint"] = fingerprint, ["review_count"] = cards.Count, ["contracts"] = MapObjects(contracts.Values),
            ["questions"] = MapObjects(questions), ["source_contexts"] = sources.Finish(), ["reviews"] = MapObjects(cards)
        };
    }

    private static (string Kind, string Value)? Contract(JsonObject fact)
    {
        string? kind = Str(fact["kind"]), value = Str(fact["value"]);
        if (value == null) return null;
        switch (kind)
        {
            case "semantic_definition":
                var loc = fact["location"];
                if (Str(fact["role"]) is not {} role || role == "receiver" || Str(loc?["path"]) is not {} path ||
                    Num(loc?["start"]?["byte_offset"]) is not {} start || Num(loc?["end"]?["byte_offset"]) is not {} end || end <= start) return null;
                return ("bound_producer", string.Create(CultureInfo.InvariantCulture, $"{path}:{start}:{end}:{role}:{value}"));
            case "configured_root_path":
                int at = value.IndexOf(" . ", StringComparison.Ordinal);
                return at < 0 ? null : (kind, value[..at]);
            case "encoding_call": case "fixed_code_relative_path": case "repository_code_target":
            case "shared_outbound_destination": case "immutable_filesystem_operand": case "shared_filesystem_producer":
                return (kind, value);
            default: return null;
        }
    }

    private static string[] ContractChecks(string kind) => kind switch
    {
        "bound_producer" => ["producer_return_and_stored_property_writers", "per_call_arguments_receiver_and_runtime_dispatch", "per_site_control_guards_and_effects"],
        "shared_outbound_destination" => ["destination_producer_and_same_owner_hooks", "caller_control_and_runtime_client_base", "per_operation_uri_authority_and_request_effects"],
        "immutable_filesystem_operand" => ["root_origin_and_authority", "per_operation_guards_and_effects"],
        "shared_filesystem_producer" => ["helper_return_and_containment_policy", "per_call_input_guards_and_resource_effects"],
        "encoding_call" => ["callable_identity_and_contract", "options_and_hooks", "exact_output_context", "complete_operand"],
        "configured_root_path" => ["root_definition_and_overrides", "exact_suffix_and_target", "target_content_and_writers"],
        _ => ["target_content_and_writers", "exact_target_identity"]
    };

    private sealed class SweepSources
    {
        private readonly List<JsonObject> contexts = [];
        private readonly Dictionary<string, List<int>> byPath = new(StringComparer.Ordinal);

        private static bool Atomic(JsonNode context) => Flag(context["truncated"]) || Num(context["location"]?["start_byte_offset"]) != null;

        public SweepSources(List<JsonObject> cards)
        {
            var files = new SortedDictionary<string, SortedDictionary<ulong, string>>(ChangedSnapshot.PathOrder);
            foreach (var card in cards)
            {
                AddLines(card["source_context"]);
                foreach (var step in Objects(card["path_steps"])) AddLines(step["context"]);
            }
            foreach (var (path, lines) in files)
            {
                ulong start = 0, end = 0;
                var block = new List<string>();
                foreach (var (line, text) in lines)
                {
                    if (block.Count > 0 && line != end + 1) Flush();
                    if (block.Count == 0) start = line;
                    end = line;
                    block.Add(text);
                }
                if (block.Count > 0) Flush();
                void Flush()
                {
                    Append(path, new()
                    {
                        ["location"] = new JsonObject { ["path"] = path, ["start_line"] = start, ["end_line"] = end },
                        ["excerpt"] = string.Join('\n', block), ["truncated"] = false
                    });
                    block.Clear();
                }
            }
            void AddLines(JsonNode? window)
            {
                if (window == null || Atomic(window)) return;
                string path = Str(window["location"]?["path"]) ?? throw new InvalidDataException("Missing context path");
                ulong start = Num(window["location"]?["start_line"]) ?? throw new InvalidDataException("Missing context line");
                if (!files.TryGetValue(path, out var lines)) files[path] = lines = [];
                var text = SourceLines(Str(window["excerpt"]) ?? "");
                for (int i = 0; i < text.Length; i++)
                {
                    ulong n = checked(start + (ulong)i);
                    if (!lines.TryAdd(n, text[i]) && lines[n] != text[i])
                        throw new InvalidDataException("conflicting source windows; inspect individual cards");
                }
            }
        }

        private int Append(string path, JsonObject context)
        {
            int id = contexts.Count;
            contexts.Add(context);
            if (!byPath.TryGetValue(path, out var list)) byPath.Add(path, list = []);
            list.Add(id);
            return id;
        }

        public string Register(JsonObject item)
        {
            var source = (JsonObject)item.DeepClone();
            source.Remove("evidence_id");
            var location = source["location"];
            string path = Str(location?["path"]) ?? "";
            if (byPath.TryGetValue(path, out var candidates))
                foreach (int i in candidates)
                {
                    var existing = contexts[i];
                    if (Num(location?["start_byte_offset"]) != null && JsonNode.DeepEquals(location, existing["location"]) &&
                        !JsonNode.DeepEquals(source["excerpt"], existing["excerpt"]))
                        throw new InvalidDataException("conflicting exact source ranges; inspect individual cards");
                    if (JsonNode.DeepEquals(existing, source)) return SourceId(i);
                }
            return SourceId(Append(path, source));
        }

        public JsonArray References(JsonObject? source)
        {
            if (source == null) return [];
            if (Atomic(source)) return JsonStrings([Register(source)]);
            var loc = source["location"];
            if (!byPath.TryGetValue(Str(loc?["path"]) ?? "", out var candidates)) return [];
            return JsonStrings(candidates.Where(i => !Atomic(contexts[i]) &&
                Num(contexts[i]["location"]?["start_line"]) <= Num(loc?["end_line"]) &&
                Num(contexts[i]["location"]?["end_line"]) >= Num(loc?["start_line"])).Select(SourceId));
        }

        public JsonArray Finish()
        {
            for (int i = 0; i < contexts.Count; i++) contexts[i]["id"] = SourceId(i);
            return MapObjects(contexts);
        }
    }
}
