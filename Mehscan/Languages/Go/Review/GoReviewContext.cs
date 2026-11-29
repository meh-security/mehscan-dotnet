using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private bool GoRelatedFacts(List<JsonObject> facts, JsonObject anchor)
        {
            if (!Tagged(anchor, GoDocument.SqlResearchTag) || Objects(anchor["context"]?["operand_facts"]).FirstOrDefault(f =>
                V(f, "role") == "query" && V(f, "kind") == "semantic_definition") is not {} producer) return false;
            bool truncated = false;
            facts.Add(SourceFact("query_producer_context", GroupSymbol(anchor), producer["location"]!, Start(producer), End(producer),
                null, "mehscan go-query-summary 1", ref truncated, margin: 2));
            return truncated;
        }
    }
}
