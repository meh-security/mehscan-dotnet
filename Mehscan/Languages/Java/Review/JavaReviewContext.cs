using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private bool JavaPathFacts(List<JsonObject> facts, JsonObject source, JsonObject sink)
        {
            bool related = JavaRelatedFacts(facts, source) | JavaRelatedFacts(facts, sink);
            if (V(source, "rule_id") is not ("java-spring-controller-service-parameter-source" or "java-spring-controller-service-multipart-source"))
                return related;
            var call = source["captures"]?["controller_call"];
            var location = call?["location"];
            if (location == null || Str(location["path"]) is not {} path || !input.Files.ContainsKey(path)) return related;
            bool truncated = false;
            facts.Add(SourceFact("caller_context", Str(call?["text"]) ?? GroupSymbol(source), location,
                checked((int)Num(location["start"]!["line"])!.Value), checked((int)Num(location["end"]!["line"])!.Value),
                Words(source, "related_evidence").FirstOrDefault(), "mehscan java-controller-service-summary 1", ref truncated));
            return related || truncated;
        }
        private bool JavaRelatedFacts(List<JsonObject> facts, JsonObject anchor)
        {
            string rule = V(anchor, "rule_id");
            bool truncated = false;
            if (rule is "java-persisted-user-command-construction-source" or "java-jackson-object-deserialization")
                foreach (string id in Words(anchor, "related_evidence").Take(4))
                {
                    if (!input.Evidence.TryGetValue(id, out var item) || !input.Files.ContainsKey(EvidencePath(item))) continue;
                    facts.Add(SourceFact("captured_definition_context", GroupSymbol(item), item["location"]!,
                        Start(item), End(item), id, V(item["provenance"]!, "engine"), ref truncated, margin: 3));
                }
            if (rule == "java-proved-shell-helper-invocation" && anchor["captures"]?["helper_execution"]?["location"] is {} location &&
                Str(location["path"]) is {} path && input.Files.ContainsKey(path))
                facts.Add(SourceFact("helper_definition_context", GroupSymbol(anchor), location,
                    (int)Num(location["start"]!["line"])!.Value, (int)Num(location["end"]!["line"])!.Value, null,
                    "mehscan java-upload-storage-summary 1", ref truncated, margin: 3));
            if (rule == "java-spring-data-resource-access")
            {
                truncated |= JavaCaptureFact(facts, anchor, "repository_definition", "mehscan java-spring-data-resource-summary 1");
                truncated |= JavaCaptureFact(facts, anchor, "selector_definition", "mehscan java-spring-data-resource-summary 1");
            }
            if (Tagged(anchor, JavaDocument.OperandResearchTag) && Objects(anchor["context"]?["operand_facts"]).FirstOrDefault(f =>
                V(f, "role") == "query" && V(f, "kind") == "semantic_definition") is {} producer)
                facts.Add(SourceFact("query_producer_context", GroupSymbol(anchor), producer["location"]!, Start(producer), End(producer),
                    null, "mehscan java-persistence-policy 1", ref truncated, margin: 2));
            return truncated;
        }

        private bool JavaCaptureFact(List<JsonObject> facts, JsonObject anchor, string capture, string engine)
        {
            if (anchor["captures"]?[capture] is not JsonObject item || item["location"] is not {} location ||
                Str(location["path"]) is not {} path || !input.Files.ContainsKey(path)) return false;
            bool truncated = false;
            facts.Add(SourceFact("captured_definition_context", GroupSymbol(anchor), location,
                Start(item), End(item), null, engine, ref truncated, margin: 3));
            return truncated;
        }

    }
}
