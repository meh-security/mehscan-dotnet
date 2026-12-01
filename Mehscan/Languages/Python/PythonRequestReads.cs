namespace Mehscan;

internal sealed partial class PythonDocument
{
    private readonly Dictionary<(int Owner, string Name), int> routeParameters = [];
    private readonly Dictionary<int, (int Parameter, string Framework)> routeRequests = [];

    private Dictionary<int, PythonEvidence> RequestReads(RuleDefinition rule, IReadOnlySet<string> localModules)
    {
        Dictionary<int, PythonEvidence> result = [];
        AddRouteInputs(rule, result);
        if (parameterTypes.Count == 0 && routeRequests.Count == 0 &&
            !names.Values.Any(value => value?.Canonical is "flask" or "flask.request")) return result;

        for (int node = 1; node < tree.Count; node++)
        {
            int collection;
            int key = -1;
            switch (Kind(node))
            {
                case "call":
                    int function = Field(node, "function");
                    if (Kind(function) != "attribute" || MemberWritten(function)) continue;
                    string method = Name(function, "attribute");
                    if (method is "get_json" or "json" or "body" or "form")
                    {
                        int receiver = Field(function, "object");
                        string? ownerType = RequestOwner(receiver, localModules);
                        if (method == "get_json" && ownerType == "flask.request" ||
                            method != "get_json" && IsAsgiRequest(ownerType) && Awaited(node)) Add(node, receiver, key);
                        if (method != "get_json") continue;
                    }
                    if (method is not ("get" or "getlist")) continue;
                    collection = Field(function, "object");
                    key = new PythonArguments(this, Field(node, "arguments")).Operand(0, null);
                    if (key < 0) continue;
                    break;
                case "subscript":
                    collection = Field(node, "value");
                    key = Field(node, "subscript");
                    if (key < 0) continue;
                    break;
                case "attribute" when Name(node, "attribute") is "body" or "data" or "query_params" or "args" or "form" or "files" or "FILES":
                    collection = node;
                    int parent = tree[node].Parent;
                    if (Kind(parent) == "subscript" && Field(parent, "value") == node ||
                        Kind(parent) == "attribute" && Name(parent, "attribute") is "get" or "getlist" &&
                        Kind(tree[parent].Parent) == "call" && Field(parent, "object") == node ||
                        Kind(parent) == "call" && Field(parent, "function") == node) continue;
                    break;
                default:
                    continue;
            }
            if (Kind(collection) != "attribute" || MemberWritten(collection)) continue;
            int owner = Field(collection, "object");
            string name = Name(collection, "attribute");
            bool supported = RequestOwner(owner, localModules) switch
            {
                "flask.request" => name is "args" or "form" or "json" or "view_args" or "headers" or "cookies" or "files" or "values" or "data",
                "django.http.HttpRequest" or "django.http.request.HttpRequest" =>
                    name is "GET" or "POST" or "FILES" or "META" or "COOKIES" or "headers" or "body",
                "rest_framework.request.Request" => name is "data" or "query_params" or "headers" or "cookies" or
                    "GET" or "POST" or "FILES" or "META" or "COOKIES" or "body",
                "fastapi.Request" or "fastapi.requests.Request" or "starlette.requests.Request" => name is "query_params" or "path_params" or "headers" or "cookies",
                _ => false
            };
            if (supported) Add(node, owner, key);
        }
        return result;

        void Add(int node, int owner, int key)
        {
            if (!Valid(node) || IsWriteTarget(node)) return;
            var location = Locate(node);
            Dictionary<string, int> operands = new(StringComparer.Ordinal) { ["request"] = owner };
            if (key >= 0) operands.Add("name", key);
            OperandFact[]? facts = routedHandlers.TryGetValue(EnclosingFunction(node), out var registrations) ? RouteBindingFacts(registrations) : null;
            result.Add(node, Observe(rule, node, location, operands, rule.Tags, facts, null));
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

    private static bool IsAsgiRequest(string? canonical) => canonical is "fastapi.Request" or "fastapi.requests.Request" or "starlette.requests.Request";

    private string? RequestOwner(int node, IReadOnlySet<string> localModules, int depth = 4)
    {
        if (node < 0 || depth == 0) return null;
        if (Kind(node) == "identifier")
        {
            string name = Text(node);
            foreach (int scope in LookupScopes(node))
            {
                if (wildcardImports.Contains(scope)) return null;
                if (!names.ContainsKey((scope, name))) continue;
                if (parameterTypes.TryGetValue((scope, name), out int annotation))
                    return Resolve(annotation, localModules)?.Canonical switch
                    {
                        "flask.Request" or "flask.wrappers.Request" => "flask.request",
                        var canonical => canonical
                    };
                if (routeRequests.TryGetValue(scope, out var request) && flowParameters.GetValueOrDefault((scope, name), -1) == request.Parameter)
                    return request.Framework;
                break;
            }
            if (Initializer(node) is >= 0 and var initializer) return RequestOwner(initializer, localModules, depth - 1);
        }
        return Resolve(node, localModules)?.Canonical == "flask.request" && !MemberWritten(node) ? "flask.request" : null;
    }

    private PythonEvidence WithRouteContext(PythonEvidence evidence, int handler)
    {
        return handlerRoutes.TryGetValue(handler, out var routes) && routes.Length != 0
            ? evidence with { Context = evidence.Context with { HttpRoutes = routes } } : evidence;
    }

    private void LinkDirectInputs(PythonEvidence sink, Dictionary<string, int> operands,
        Dictionary<int, PythonEvidence> ingress, List<DirectPath> paths, bool composition = false)
    {
        Dictionary<string, DirectPath>? linked = null;
        foreach (var relation in RuleCatalog.Relations.Value[sink.Capability])
        foreach (string role in relation.Inputs)
        {
            if (!operands.TryGetValue(role, out int operand)) continue;
            int budget = FlowBudget;
            var (flowValue, protection) = InputFlow(sink, operand, role, relation.Protection);
            foreach (var (origin, steps) in LocalOrigins(flowValue, ingress, composition, 8, ref budget, sink.Capability == "resource_access"))
            {
                if (!relation.Sources.Contains(origin.Capability)) continue;
                string id = EvidenceId.Hash("path-", origin.Id + "\\0" + sink.Id + "\\0" + string.Join(',', relation.Cwes));
                linked ??= new(StringComparer.Ordinal);
                if (linked.TryGetValue(id, out var previous) && (previous.State != "protected" || protection != null)) continue;
                string state = protection != null ? "protected" : steps.Length == 0 ? "direct" : "propagated";
                PathStep[] chain = [new("source", origin.Location, origin.Id), .. steps];
                if (protection != null) chain = [.. chain, protection];
                linked[id] = new(id, origin.Id, sink.Id, sink.Capability, relation.Cwes, state,
                    [.. chain, new("sink", sink.Location, sink.Id)], null,
                    new(steps.Length == 0 ? "mehscan Python direct operand 1" : "mehscan Python local operand 1", steps.Length),
                    protection == null ? null : [protection.EvidenceId!]);
            }
        }
        if (linked != null) paths.AddRange(linked.Values);
    }

    private (int Value, PathStep? Protection) InputFlow(PythonEvidence sink, int operand, string role, string? capability)
    {
        if (sink.RuleId == HtmlOutput && role == "content" && HtmlEncoder(StableValue(operand)) is {} encoding)
        {
            var location = Locate(StableValue(operand));
            return (encoding.Value, new("protection", location, EvidenceId.For(location.Path, HtmlEncoding, location.Start.ByteOffset, location.End.ByteOffset)));
        }
        var guard = GuardFor(sink, operand, capability);
        return (operand, guard == null ? null : new("protection", guard.Location, guard.Id));
    }

    private IReadOnlyList<(PythonEvidence Source, PathStep[] Steps)> LocalOrigins(int node, Dictionary<int, PythonEvidence> ingress,
        bool composition, int depth, ref int budget, bool followLookup = false)
    {
        if (depth <= 0 || --budget < 0) return [];
        node = UnwrapSql(node);
        if (ingress.TryGetValue(node, out var exact)) return [(exact, [])];
        if (RouteParameterSource(node) is >= 0 and var declaration && ingress.TryGetValue(declaration, out var parameter))
            return [(parameter, [new("alias", Locate(node), null, Text(node))])];

        List<(PythonEvidence, PathStep[])>? origins = null;
        foreach (int input in ValueInputs(node, composition, followLookup))
        foreach (var (origin, steps) in LocalOrigins(input, ingress, composition, depth - 1, ref budget, followLookup))
            (origins ??= []).Add((origin, [.. steps, new(Kind(node) == "identifier" ? "assignment" : "alias", Locate(node), null,
                Kind(node) == "identifier" ? Text(node) : "local value selection or composition")]));
        return origins ?? (IReadOnlyList<(PythonEvidence, PathStep[])>)[];
    }

    private int[] ValueInputs(int node, bool composition, bool followLookup = false) => Kind(node) switch
    {
        "identifier" => LocalValueInputs(node),
        "subscript" => [Field(node, "value")],
        "binary_operator" when composition && Name(node, "operator") == "+" => [Field(node, "left"), Field(node, "right")],
        "conditional_expression" when composition && Children(node).ToArray() is [var consequence, _, var alternative] => [consequence, alternative],
        "string" when composition => [.. Children(node).Where(child => Kind(child) == "interpolation").Take(16).Select(child => Field(child, "expression"))],
        "concatenated_string" when composition => [.. Children(node).Take(16)],
        "call" when followLookup && djangoLookupSelectors?.TryGetValue(node, out int selector) == true => [selector],
        "call" when composition => TransformInputs(node),
        _ => []
    };

    private int[] TransformInputs(int call)
    {
        int function = Field(call, "function");
        string? canonical = Resolve(function, bindingModules)?.Canonical;
        string? operand = canonical switch
        {
            "os.path.realpath" or "os.path.abspath" or "os.path.normpath" => "path",
            "urllib.parse.unquote" or "urllib.parse.unquote_plus" => "string",
            "base64.b64decode" or "base64.urlsafe_b64decode" => "s",
            _ => null
        };
        if (operand != null)
            return Args(call).Operand(0, operand) is >= 0 and var value ? [value] : [];
        if (canonical == "re.sub")
            return Args(call).Operand(2, "string") is >= 0 and var text ? [text] : [];
        if (canonical is "os.path.join" or "posixpath.join" or "ntpath.join")
        {
            var args = Args(call);
            if (!args.FixedPositionalCount || args.OpaqueKeywords || args.PositionalCount > 12) return [];
            return [.. Enumerable.Range(0, args.PositionalCount).Select(index => args.Operand(index, null))];
        }
        if (Kind(function) == "attribute" && Name(function, "attribute") == "format" &&
            String(Field(function, "object")) is { Length: <= 4096 } format)
            return FormatInputs(format, Args(call));
        if (Kind(function) == "attribute" && Name(function, "attribute") == "decode" && !MemberWritten(function) &&
            Field(function, "object") is >= 0 and var decoded && ByteRequestInput(StableValue(decoded))) return [decoded];
        if (objectBodyParameters.Count != 0 && Kind(function) == "attribute" && Name(function, "attribute") == "get")
        {
            int receiver = Field(function, "object");
            if (objectBodyParameters.Contains(RouteParameterSource(StableValue(receiver))) && Args(call).Operand(0, null) >= 0)
                return [receiver];
        }
        return [];
    }

    private bool ByteRequestInput(int node)
    {
        if (requestInputs?.GetValueOrDefault(node) is not {} input) return false;
        if (input.RuleId == UploadContent) return true;
        if (Kind(node) == "attribute" && Name(node, "attribute") == "body")
            return RequestOwner(Field(node, "object"), bindingModules) is "django.http.HttpRequest" or "django.http.request.HttpRequest" or "rest_framework.request.Request";
        int function = Field(node, "function");
        return Kind(node) == "call" && Name(function, "attribute") == "body" && IsAsgiRequest(RequestOwner(Field(function, "object"), bindingModules));
    }

    private static int[] FormatInputs(ReadOnlySpan<char> template, PythonArguments args)
    {
        if (!args.FixedPositionalCount || args.OpaqueKeywords) return [];
        int next = 0;
        List<int> operands = [];
        while (!template.IsEmpty)
        {
            int open = template.IndexOf('{');
            if (open < 0) break;
            template = template[(open + 1)..];
            if (!template.IsEmpty && template[0] == '{')
            {
                template = template[1..];
                continue;
            }
            int close = template.IndexOf('}');
            if (close < 0 || operands.Count >= 12) return [];
            var slot = template[..close];
            int value;
            if (slot.IsEmpty) value = args.Operand(next++, null);
            else if (int.TryParse(slot, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int position))
                value = args.Operand(position, null);
            else value = args.Keyword(slot.ToString());
            if (value < 0) return [];
            operands.Add(value);
            template = template[(close + 1)..];
        }
        return [.. operands.Distinct()];
    }
}
