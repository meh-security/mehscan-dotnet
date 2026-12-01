using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private bool PhpModelPathFacts(List<JsonObject> output, JsonObject source, JsonObject sink, JsonObject[] steps)
        {
            bool truncated = false;
            foreach (var fact in Objects(source["context"]?["operand_facts"])
                .Concat(Objects(sink["context"]?["operand_facts"])))
            {
                string? role = V(fact, "role") switch
                {
                    "php_form_request_authorization" => "php_form_request_authorization_context",
                    "model_persistence" => "php_model_persistence_context",
                    _ => null
                };
                if (role != null && fact["location"] is {} location && input.Files.ContainsKey(EvidencePath(fact)))
                    output.Add(SourceFact(role, V(fact, "value"), location, Start(fact), End(fact), null,
                        "mehscan PHP source binding", ref truncated, margin: 0));
            }
            foreach (var step in steps)
            {
                string? role = Str(step["symbol"]) switch
                {
                    PhpDocument.ModelAuthorization => "php_model_authorization_context",
                    PhpDocument.FormAuthorization => "php_form_request_authorization_context",
                    _ => null
                };
                if (role != null && step["location"] is {} location && input.Files.ContainsKey(EvidencePath(step)))
                    output.Add(SourceFact(role, V(step, "symbol"), location, Start(step), End(step), null,
                        "mehscan PHP source binding", ref truncated, margin: 0));
            }
            return truncated;
        }
    }
}
