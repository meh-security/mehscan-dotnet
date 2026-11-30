using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private bool PythonSqlFacts(List<JsonObject> output, JsonObject anchor)
        {
            bool truncated = false;
            foreach (var fact in Objects(anchor["context"]?["operand_facts"]).Where(f => V(f, "kind") == "semantic_definition")
                .Where(f => V(f, "role") is "query_producer" or "database_receiver").Take(8))
            {
                if (fact["location"] is not {} location || Str(location["path"]) is not {} path || !input.Files.ContainsKey(path)) continue;
                string role = V(fact, "role") == "query_producer" ? "python_sql_configuration_context" : "python_sql_receiver_context";
                output.Add(SourceFact(role, GroupSymbol(anchor), location, Start(fact), End(fact), Str(anchor["id"]),
                    "mehscan Python SQL receiver and configuration binding", ref truncated, margin: 0));
            }
            return truncated;
        }
    }
}
