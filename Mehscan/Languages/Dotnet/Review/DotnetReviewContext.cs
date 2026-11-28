using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private bool DotnetPathFacts(List<JsonObject> facts, JsonObject source, JsonObject sink, JsonNode candidateSink, JsonObject[] steps)
        {
            string sinkRule = V(sink, "rule_id");
            bool auxiliary = false;
            if (sinkRule == "csharp-request-controlled-role-assignment") auxiliary |= csharpNames.Value.PrivilegeAssignment(facts, candidateSink);
            auxiliary |= csharpNames.Value.Enrich(facts, [source, sink], steps);
            if (sinkRule == "csharp-request-controlled-role-assignment")
                facts.RemoveAll(f => V(f, "role") == "reference_use_context" || V(f, "role") == "helper_definition_context" && V(f, "symbol") != CaptureText(source, "type"));
            return auxiliary;
        }

        private ObservationFacts DotnetObservationFacts(List<JsonObject> facts, JsonObject anchor, JsonObject[] items)
        {
            string path = EvidencePath(anchor);
            bool truncated = input.Files[path].Language == AstGrep.Language.Csharp && csharpNames.Value.Enrich(facts, items, null);
            if (V(anchor, "rule_id") == "csharp-razor-html-raw-output" && anchor["captures"]?["html"] != null)
                truncated |= storedModel.Value.AddFacts(anchor, System.Text.Encoding.UTF8.GetString(sources[path].Bytes), facts);
            return new(truncated, false);
        }
    }
}
