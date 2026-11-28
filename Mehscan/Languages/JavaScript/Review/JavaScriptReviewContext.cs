using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private bool JavaScriptPathFacts(List<JsonObject> facts, JsonObject source, JsonObject sink, JsonObject[] steps)
        {
            bool auxiliary = false;
            auxiliary |= AddLocalControls(facts, sink, [sink]);
            auxiliary |= AddCallerExamples(facts, sink);
            auxiliary |= AddMemberFacts(facts, steps, 6);
            auxiliary |= javaScriptNames.Value.Enrich(facts, [source, sink], steps);
            AddBrowserEndpointFacts(facts);
            auxiliary |= AddAngularFacts(facts, steps.Select(EvidencePath), sink, 8, [source, sink]);
            return auxiliary;
        }

        private ObservationFacts JavaScriptObservationFacts(List<JsonObject> facts, JsonObject anchor, JsonObject[] items)
        {
            string path = EvidencePath(anchor);
            bool auxiliary = AddVueDomFacts(facts, anchor);
            bool frontendTruncated = AddFrontendFacts(facts, anchor, ref auxiliary);
            if (JavaScriptAnalysis.Supports(input.Files[path].Language))
            {
                if (Tagged(anchor, JavaScriptDocument.SdkQueryResearchTag) && Objects(anchor["context"]?["operand_facts"]).FirstOrDefault(f =>
                    V(f, "role") == "query" && V(f, "kind") == "semantic_definition") is {} producer)
                    facts.Add(SourceFact("query_producer_context", GroupSymbol(anchor), producer["location"]!, Start(producer), End(producer),
                        null, "mehscan javascript-query-summary 1", ref auxiliary, margin: 2));
                auxiliary |= AddLocalControls(facts, anchor, items);
                auxiliary |= AddCallerExamples(facts, anchor);
                if (V(anchor, "capability") != "resource_access") auxiliary |= AddMemberFacts(facts, [anchor], 4);
                var operation = ResourceOperation(anchor);
                if (operation != null && FrontendDocument(input.Files[path]) is {} resourceFile) auxiliary |= resourceFile.LocalFacts(operation, facts, 4);
                string? window = sources[path].Slice(Math.Max(1, items.Min(Start) - context), items.Max(End) + context, out _).Text;
                auxiliary |= javaScriptNames.Value.Enrich(facts, items, null, window, operation != null);
                AddBrowserEndpointFacts(facts);
                auxiliary |= AddAngularFacts(facts, [path], anchor, 6);
            }
            return new(auxiliary || frontendTruncated, frontendTruncated);
        }
    }
}
