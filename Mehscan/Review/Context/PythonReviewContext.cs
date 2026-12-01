using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private bool PythonObservationFacts(List<JsonObject> output, JsonObject anchor)
        {
            bool truncated = false;
            foreach (var fact in Objects(anchor["context"]?["operand_facts"]).Where(f => V(f, "kind") == "semantic_definition")
                .Where(f => V(f, "role") is "query_producer" or "database_receiver" or "mutation_effect" or "mutation_handoff" or
                    "mutation_registration" or "route_registration" or "route_guard" or "route_dependency" or "orm_model" or "queryset_producer" or
                    "html_template_binding" or "credential_source")
                .OrderBy(f => V(f, "role") == "mutation_registration").Take(8))
            {
                if (fact["location"] is not {} location || Str(location["path"]) is not {} path || !input.Files.ContainsKey(path)) continue;
                string role = V(fact, "role") switch
                {
                    "query_producer" => "python_sql_configuration_context",
                    "database_receiver" => "python_sql_receiver_context",
                    "mutation_effect" => "python_mutation_effect_context",
                    "mutation_handoff" => "python_mutation_handoff_context",
                    "route_registration" or "route_guard" or "route_dependency" => "python_route_registration_context",
                    "orm_model" => "python_orm_model_context",
                    "queryset_producer" => "python_queryset_producer_context",
                    "html_template_binding" => "python_template_context",
                    "credential_source" => "python_credential_source_context",
                    _ => "python_mutation_registration_context"
                };
                string? evidenceId = role == "python_route_registration_context" ? null : Str(anchor["id"]);
                output.Add(SourceFact(role, GroupSymbol(anchor), location, Start(fact), End(fact), evidenceId,
                    "mehscan Python source binding", ref truncated, margin: 0));
            }
            return truncated;
        }
    }
}
