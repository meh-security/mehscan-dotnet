namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string ExpressFileDelivery = "express-file-delivery";
    private const string NodeApiEngine = "ast-grep 0.45.1 + bounded-node-api";

    private void CollectExpressFileDelivery()
    {
        if (!moduleNames.Contains("express") && !moduleNames.Contains("express-serve-static-core")) return;
        var deliveries = calls.Where(n => Kind(n) == "call_expression" && ValidSite(n) &&
            Text(Field(Callee(n), "property")) is "sendFile" or "download").ToArray();
        if (deliveries.Length == 0) return;
        var registered = ExpressResponseHandlers();
        var checkedOwners = new Dictionary<int, HashSet<string>>();
        foreach (int call in deliveries)
        {
            int owner = Scope(call), callee = Callee(call);
            if (!Function(Kind(owner))) continue;
            if (!checkedOwners.TryGetValue(owner, out var parameters))
                checkedOwners[owner] = parameters = ExpressResponseParameters(owner, registered.Contains(owner));
            string method = Text(Field(callee, "property"));
            int response = FileResponseReceiver(Field(callee, "object"), owner, parameters);
            if (response < 0 || ResponseMethodChanged(response, call, method)) continue;
            var args = Children(Field(call, "arguments")).ToArray();
            if (args.Length > 0) AddExpressFileDelivery(call, method, args);
        }
    }

    private HashSet<int> ExpressResponseHandlers()
    {
        var handlers = new HashSet<int>();
        if (!moduleNames.Contains("express")) return handlers;
        foreach (int call in calls)
        {
            int callee = Callee(call);
            if (Text(Field(callee, "property")) is not ("get" or "post" or "put" or "patch" or "delete" or "head" or "options" or "all" or "use") ||
                !ExpressRouter(Field(callee, "object"))) continue;
            foreach (int arg in Children(Field(call, "arguments")))
            {
                int handler = arg;
                if (Kind(handler) == "identifier" && Lookup(Text(handler), handler) is {} binding &&
                    !writes.GetValueOrDefault(Text(handler), []).Any(w => w < handler && Lookup(Text(handler), w) == binding))
                    handler = binding.Value >= 0 ? binding.Value : binding.Declaration;
                if (Function(Kind(handler)) && ValidSite(handler)) handlers.Add(handler);
            }
        }
        return handlers;

        bool ExpressRouter(int node, int depth = 0)
        {
            if (depth > 3) return false;
            if (Kind(node) == "call_expression" && Text(Field(Callee(node), "property")) == "route")
                return ExpressRouter(Field(Callee(node), "object"), depth + 1);
            if (Kind(node) != "identifier" || ValueBinding(node) is not {} binding || Kind(binding.Value) != "call_expression") return false;
            int factory = Callee(binding.Value);
            string observed = Member(factory);
            string name = observed.Split('.')[0];
            if (Lookup(name, factory) is not { Target: not null } import ||
                writes.GetValueOrDefault(name, []).Any(w => w < factory && Lookup(name, w) == import))
                return false;
            return Resolve(observed, factory).Name is "express" or "express.Router";
        }
    }

    private HashSet<string> ExpressResponseParameters(int owner, bool registered)
    {
        HashSet<string> names = new(StringComparer.Ordinal);
        var parameters = Children(Field(owner, "parameters")).ToArray();
        for (int i = 0; i < parameters.Length; i++)
        {
            int parameter = parameters[i];
            int name = Kind(parameter) == "identifier" ? parameter : Field(parameter, "pattern");
            if (Kind(name) == "identifier" && IsExpressType(Text(Field(parameter, "type")), "Response"))
                names.Add(Text(name));
        }
        int declaration = tree[owner].Parent;
        if ((registered || Kind(declaration) == "variable_declarator" && IsExpressType(Text(Field(declaration, "type")), "RequestHandler")) &&
            parameters.Length is >= 2 and <= 4 &&
            parameters.All(p => Kind(p) == "identifier" || Kind(p) == "required_parameter" && Kind(Field(p, "pattern")) == "identifier" && Field(p, "value") < 0))
        {
            int parameter = parameters[parameters.Length == 4 ? 2 : 1];
            names.Add(Text(Kind(parameter) == "identifier" ? parameter : Field(parameter, "pattern")));
        }
        return names;
    }

    private int FileResponseReceiver(int node, int owner, HashSet<string> parameters, int depth = 0)
    {
        if (depth > 4) return -1;
        if (Kind(node) == "identifier")
        {
            string name = Text(node);
            if (Lookup(name, node) is not {} binding || writes.GetValueOrDefault(name, []).Any(w => w < node && Lookup(name, w) == binding))
                return -1;
            if (binding.Declaration == owner && parameters.Contains(name)) return node;
            return ValueBinding(node) is {} alias ? FileResponseReceiver(alias.Value, owner, parameters, depth + 1) : -1;
        }
        if (Kind(node) != "call_expression") return -1;
        int callee = Callee(node);
        string method = Text(Field(callee, "property"));
        if (method is not ("status" or "set" or "header" or "type" or "attachment" or "append")) return -1;
        int receiver = FileResponseReceiver(Field(callee, "object"), owner, parameters, depth + 1);
        return receiver >= 0 && !ResponseMethodChanged(receiver, node, method) ? receiver : -1;
    }

    private bool ResponseMethodChanged(int receiver, int use, string method)
    {
        string name = Text(receiver);
        var binding = Lookup(name, receiver);
        return BodyNodes(Scope(use)).TakeWhile(n => n < use).Any(n =>
        {
            if (Kind(n) is not ("assignment_expression" or "augmented_assignment_expression" or "update_expression")) return false;
            int left = Field(n, Kind(n) == "update_expression" ? "argument" : "left");
            if (Kind(left) is not ("member_expression" or "subscript_expression")) return false;
            int target = Field(left, "object");
            return OwnsResponse(target) &&
                (Kind(left) == "subscript_expression" || Text(Field(left, "property")) == method);
        });

        bool OwnsResponse(int target)
        {
            for (int depth = 0; depth <= 4 && Kind(target) == "identifier"; depth++)
            {
                if (Text(target) == name && Lookup(name, target) == binding) return true;
                if (ValueBinding(target) is not {} alias) return false;
                target = alias.Value;
            }
            return false;
        }
    }

    private void AddExpressFileDelivery(int call, string method, int[] args)
    {
        Dictionary<string, int> operands = new(StringComparer.Ordinal) { ["path"] = args[0] };
        int options = -1;
        if (args.Length > 1)
        {
            if (method == "sendFile" || Kind(args[1]) == "object") options = args[1];
            else if (args.Length > 2) options = args[2];
        }
        List<string> tags = ["exact-api-boundary", "review-admission:source-sink-required", "file-delivery"];
        if (options >= 0 && !Function(Kind(options)) &&
            !(Kind(options) == "identifier" && Lookup(Text(options), options) is {} callback &&
                Function(Kind(callback.Value >= 0 ? callback.Value : callback.Declaration))))
        {
            operands["file_options"] = options;
            var properties = Children(options).Where(n => Kind(n) != "comment").ToArray();
            var roots = properties.Where(n => Text(Field(n, "key")).Trim('\'', '"') == "root").ToArray();
            if (Kind(options) != "object" || properties.Any(n => Kind(n) != "pair" || Kind(Field(n, "key")) == "computed_property_name") || roots.Length > 1)
                tags.Add("file-root:unresolved-options");
            else if (roots is [int root]) operands["root"] = Field(root, "value");
        }

        string rule = Label + "-" + ExpressFileDelivery;
        Procedural(call, ExpressFileDelivery, "sink", "filesystem_read", operands, ["CWE-22"], [.. tags], "high", NodeApiEngine,
            new("express.Response." + method, Text(Callee(call)), "alias", "high"), literalRole: "path");
        if (operands.TryGetValue("root", out int node))
            observations[(rule, call)].Context.Literals!["root"] = Literal(node);
    }
}
