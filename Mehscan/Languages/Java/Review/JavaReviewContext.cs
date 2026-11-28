using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private bool JavaPathFacts(List<JsonObject> facts, JsonObject source)
        {
            if (V(source, "rule_id") is not ("java-spring-controller-service-parameter-source" or "java-spring-controller-service-multipart-source"))
                return false;
            var call = source["captures"]?["controller_call"];
            var location = call?["location"];
            if (location == null || Str(location["path"]) is not {} path || !input.Files.ContainsKey(path)) return false;
            bool truncated = false;
            facts.Add(SourceFact("caller_context", Str(call?["text"]) ?? GroupSymbol(source), location,
                checked((int)Num(location["start"]!["line"])!.Value), checked((int)Num(location["end"]!["line"])!.Value),
                Words(source, "related_evidence").FirstOrDefault(), "mehscan java-controller-service-summary 1", ref truncated));
            return truncated;
        }
    }
}
