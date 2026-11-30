namespace Mehscan;

internal sealed partial class PythonDocument
{
    private Dictionary<int, PythonEvidence> RequestReads(RuleDefinition rule, IReadOnlySet<string> localModules, ChangedRange[]? changed)
    {
        Dictionary<int, PythonEvidence> result = [];
        if (parameterTypes.Count == 0 && !names.Values.Any(value => value?.Canonical is "flask" or "flask.request")) return result;

        for (int node = 1; node < tree.Count; node++)
        {
            int collection;
            int key = -1;
            switch (Kind(node))
            {
                case "call":
                    int function = Field(node, "function");
                    if (Kind(function) != "attribute") continue;
                    string method = Name(function, "attribute");
                    if (method == "get_json" && RequestOwner(Field(function, "object"), localModules) == "flask.request")
                    {
                        Add(node, Field(function, "object"), key);
                        continue;
                    }
                    if (method != "get") continue;
                    collection = Field(function, "object");
                    key = new PythonArguments(this, Field(node, "arguments")).Operand(0, null);
                    if (key < 0) continue;
                    break;
                case "subscript":
                    collection = Field(node, "value");
                    key = Field(node, "subscript");
                    if (key < 0) continue;
                    break;
                case "attribute" when Name(node, "attribute") is "body" or "data" or "query_params":
                    collection = node;
                    int parent = tree[node].Parent;
                    if (Kind(parent) == "subscript" && Field(parent, "value") == node ||
                        Kind(parent) == "attribute" && Name(parent, "attribute") == "get" &&
                        Kind(tree[parent].Parent) == "call" && Field(parent, "object") == node) continue;
                    break;
                default:
                    continue;
            }
            if (Kind(collection) != "attribute") continue;
            int owner = Field(collection, "object");
            string name = Name(collection, "attribute");
            bool supported = RequestOwner(owner, localModules) switch
            {
                "flask.request" => name is "args" or "form" or "json" or "view_args" or "headers" or "cookies",
                "django.http.HttpRequest" or "django.http.request.HttpRequest" =>
                    name is "GET" or "POST" or "FILES" or "META" or "COOKIES" or "headers" or "body",
                "rest_framework.request.Request" => name is "data" or "query_params" or "headers" or "cookies",
                "fastapi.Request" or "starlette.requests.Request" => name is "query_params" or "path_params" or "headers" or "cookies",
                _ => false
            };
            if (supported) Add(node, owner, key);
        }
        return result;

        void Add(int node, int owner, int key)
        {
            if (!Valid(node) || IsWriteTarget(node)) return;
            var location = Locate(node);
            if (changed is { Length: > 0 } && !Scanner.Overlaps(changed, location)) return;
            Dictionary<string, int> operands = new(StringComparer.Ordinal) { ["request"] = owner };
            if (key >= 0) operands.Add("name", key);
            result.Add(node, Observe(rule, node, location, operands, rule.Tags, null, null));
        }
    }

    private bool IsWriteTarget(int node)
    {
        foreach (int ancestor in tree.Ancestors(node))
        {
            if (Kind(ancestor) is "delete_statement") return true;
            if (Kind(ancestor) is not ("assignment" or "augmented_assignment" or "for_statement" or "for_in_clause")) continue;
            int left = Field(ancestor, "left");
            if (left >= 0 && node >= left && node < tree[left].Next)
                return Kind(node) is "subscript" or "attribute" && node == left;
        }
        return false;
    }

    private string? RequestOwner(int node, IReadOnlySet<string> localModules)
    {
        if (Kind(node) == "identifier" && parameterTypes.TryGetValue((scopes[node], Text(node)), out int annotation))
            return Resolve(annotation, localModules)?.Canonical;
        return Resolve(node, localModules)?.Canonical == "flask.request" ? "flask.request" : null;
    }

    private static void LinkDirectInputs(PythonEvidence sink, Dictionary<string, int> operands,
        Dictionary<int, PythonEvidence> ingress, List<DirectPath> paths)
    {
        var linked = new HashSet<string>(StringComparer.Ordinal);
        foreach (var relation in RuleCatalog.Relations.Value[sink.Capability])
        foreach (string role in relation.Inputs)
        {
            if (!operands.TryGetValue(role, out int operand) || !ingress.TryGetValue(operand, out var source) ||
                !relation.Sources.Contains(source.Capability)) continue;
            string id = EvidenceId.Hash("path-", source.Id + "\0" + sink.Id + "\0" + string.Join(',', relation.Cwes));
            if (!linked.Add(id)) continue;
            paths.Add(new(id, source.Id, sink.Id, sink.Capability, relation.Cwes, "direct",
                [new("source", source.Location, source.Id), new("sink", sink.Location, sink.Id)], null,
                new("mehscan Python direct operand 1", 0)));
        }
    }
}
