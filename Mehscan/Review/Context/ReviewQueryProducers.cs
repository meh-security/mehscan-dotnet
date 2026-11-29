using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private bool QueryProducerFacts(List<JsonObject> facts, JsonObject anchor)
        {
            bool rust = Tagged(anchor, RustDocument.SqlResearchTag);
            if ((!rust && !Tagged(anchor, GoDocument.SqlResearchTag)) || Objects(anchor["context"]?["operand_facts"]).FirstOrDefault(f =>
                V(f, "role") == "query" && V(f, "kind") == "semantic_definition") is not {} producer) return false;
            bool truncated = false;
            facts.Add(SourceFact("query_producer_context", GroupSymbol(anchor), producer["location"]!, Start(producer), End(producer),
                null, rust ? "mehscan rust-query-summary 1" : "mehscan go-query-summary 1", ref truncated, margin: 2));
            return truncated;
        }
    }
}
