namespace Mehscan;

internal sealed partial class PhpDocument
{
    private (int Site, bool Found) LastWrite(int variable, int at)
    {
        if (Kind(variable) != "variable_name" || !writes.TryGetValue((Scope(at), Text(variable)), out var sites))
            return (-1, false);
        int index = sites.BinarySearch(at);
        index = index >= 0 ? index - 1 : ~index - 1;
        // An ordinary assignment takes effect after evaluation of its right-hand side.
        while (index >= 0 && Kind(sites[index]) == "assignment_expression" &&
            Kind(Field(sites[index], "left")) == "variable_name" &&
            Field(sites[index], "right") is >= 0 and var right && at >= right && at < tree[right].Next)
            index--;
        return index >= 0 ? (sites[index], true) : (-1, false);
    }

    private int ValueAt(int variable, int at, bool checkCalls = false)
    {
        var (site, found) = LastWrite(variable, at);
        if (!found || Kind(site) != "assignment_expression" || Kind(Field(site, "left")) != "variable_name" ||
            !MandatoryBefore(site, at) || IncludesBetween(site, at).Any() ||
            checkCalls && PassedBetween(Text(variable), site, at)) return -1;
        return Field(site, "right");
    }

    private int StableValue(int node, int depth = 6)
    {
        node = Unwrap(node);
        for (int i = 0; i < depth && Kind(node) == "variable_name" && ValueAt(node, node, checkCalls: true) is >= 0 and var value; i++)
            node = Unwrap(value);
        return node;
    }

    private IEnumerable<int> IncludesBetween(int prior, int use) => includes.TryGetValue(Scope(use), out var sites)
        ? sites.Where(site => site > prior && site < use) : [];

    private bool PassedBetween(string variable, int prior, int use, bool includeNested = false)
    {
        if (!callsByScope.TryGetValue(Scope(use), out var sites)) return false;
        int index = sites.BinarySearch(prior);
        index = index >= 0 ? index + 1 : ~index;
        int budget = 64;
        int end = includeNested ? tree[use].Next : use;
        for (; index < sites.Count && sites[index] < end; index++)
        {
            int site = sites[index];
            if (!includeNested && prior != Scope(use) && site < tree[prior].Next || tree[site].Next > end) continue;
            if (--budget == 0) return true;
            if (PassedTo(site, variable) && Resolve(Field(site, "function"), true) is not
                ("parse_url" or "realpath" or "htmlspecialchars" or "htmlentities" or "escapeshellarg" or "json_decode" or "strlen" or "is_string" or "is_null") &&
                !PassedByValue(site, variable)) return true;
        }
        return false;
    }

    private bool PassedTo(int call, string variable) => Children(Field(call, "arguments"))
        .Any(argument => Children(argument).Any(value => Kind(value) == "variable_name" && Text(value) == variable));

    private bool ModuleReceivesAfter(string variable, int producer) => callsByScope.TryGetValue(0, out var calls) &&
        calls.Any(call => call >= tree[producer].Next && PassedTo(call, variable));

    private string? BoundType(int expression, int use, int depth = 8)
    {
        if (depth == 0) return null;
        expression = Unwrap(expression);
        switch (Kind(expression))
        {
            case "variable_name":
                var (site, found) = LastWrite(expression, use);
                if (found)
                    return ValueAt(expression, use, checkCalls: true) is >= 0 and var value ? BoundType(value, value, depth - 1) : null;
                string variable = Text(expression);
                if (variable == "$this" && classes[expression] != 0) return ClassName(classes[expression]);
                if (types.TryGetValue((Scope(use), variable), out int annotation) && !PassedBetween(variable, Scope(use), use))
                    return Resolve(annotation, function: false, allowOwned: true);
                if (CapturesValue(Scope(use), variable))
                    return BoundType(expression, executedClosures[Scope(use)], depth - 1);
                return IncludedType(variable, use, depth - 1);
            case "object_creation_expression":
                return Resolve(Children(expression).FirstOrDefault(n => Kind(n) != "arguments", -1), function: false, allowOwned: true);
            case "member_access_expression" when FieldText(expression, "object") == "$this":
                return propertyTypes.TryGetValue((classes[expression], FieldText(expression, "name")), out int property)
                    ? Resolve(property, function: false, allowOwned: true) : null;
            case "function_call_expression" when Resolve(Field(expression, "function"), true) is "mysqli_connect":
                return "mysqli";
            case "scoped_call_expression" when Resolve(Field(expression, "scope"), false) == "illuminate\\support\\facades\\db":
                return FieldText(expression, "name").ToLowerInvariant() switch
                {
                    "table" or "query" => "illuminate\\database\\query\\builder",
                    "connection" => "illuminate\\database\\connection",
                    _ => null
                };
            case "scoped_call_expression":
                return Resolve(Field(expression, "scope"), false, allowOwned: true) is {} model && IsModel(model) &&
                    FieldText(expression, "name").ToLowerInvariant() is "query" or "where" or "wherekey" or "wherein" ? EloquentBuilder :
                    ReturnType(OwnedInvocation(expression, depth - 1));
            case "member_call_expression" or "nullsafe_member_call_expression":
                string method = FieldText(expression, "name").ToLowerInvariant();
                string? receiver = BoundType(Field(expression, "object"), expression, depth - 1);
                return method switch
                {
                    "prepare" or "query" when receiver == "pdo" && !project.IsClass(receiver) => "pdostatement",
                    "createserver" or "selectserver" when receiver == "mongodb\\driver\\manager" => "mongodb\\driver\\server",
                    "createquerybuilder" when receiver == "doctrine\\orm\\entitymanagerinterface" => "doctrine\\orm\\querybuilder",
                    "createquerybuilder" when receiver == "doctrine\\dbal\\connection" => "doctrine\\dbal\\query\\querybuilder",
                    "table" when receiver == "illuminate\\database\\connection" => "illuminate\\database\\query\\builder",
                    "select" or "addselect" or "where" or "orwhere" or "wherein" or "wherenull" or "from" or "join" or "leftjoin" or
                    "limit" or "orderby" or "groupby" or "selectraw" or "whereraw" when QueryBuilder(receiver) => receiver,
                    "with" or "scopes" or "wherehas" or "orwherehas" or "wherekey" or "lockforupdate" when receiver == EloquentBuilder => receiver,
                    _ => ReturnType(OwnedInvocation(receiver, expression))
                };
            default:
                return null;
        }
    }

    private static string? ReturnType(Reference? method) => method is {} target
        ? target.Document.Resolve(target.Document.Field(target.Node, "return_type"), false, allowOwned: true) : null;

    private string? IncludedType(string variable, int use, int depth)
    {
        var prior = IncludesBetween(Scope(use), use).Take(2).ToArray();
        if (prior is not [var include] || !MandatoryBefore(include, use) || PassedBetween(variable, include, use) ||
            IncludeTarget(Children(include).FirstOrDefault(-1)) is not {} path || project.File(path) is not {} target ||
            target.includes.ContainsKey(0) || !target.writes.TryGetValue((0, variable), out var writes) || writes is not [var producer] ||
            target.Kind(producer) != "assignment_expression" || target.Parent(target.Parent(producer)) != 0 ||
            target.ModuleReceivesAfter(variable, producer)) return null;
        int value = target.Field(producer, "right");
        return target.BoundType(value, value, depth);
    }

    private string? IncludeTarget(int operand)
    {
        operand = StableValue(operand);
        if (!CodePath(operand, 6, out string? target, out bool rooted) || !rooted || target == null ||
            target.AsSpan().IndexOfAny(':', '\\', '\0') >= 0) return null;
        var output = new List<string>();
        foreach (string part in target.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == ".") continue;
            if (part == "..")
            {
                if (output.Count == 0) return null;
                output.RemoveAt(output.Count - 1);
            }
            else output.Add(part);
        }
        return output.Count == 0 ? null : string.Join('/', output);
    }

    private bool CodePath(int node, int depth, out string? value, out bool rooted)
    {
        node = Unwrap(node);
        rooted = false;
        value = null;
        if (depth == 0) return false;
        if (StringValue(node) is {} literal)
        {
            value = literal;
            return true;
        }
        if (IsCodeDirectory(node))
        {
            rooted = true;
            int last = Path.LastIndexOf('/');
            value = last < 0 ? "" : Path[..last];
            return true;
        }
        if (IsConcat(node) && CodePath(Field(node, "left"), depth - 1, out string? left, out rooted) &&
            CodePath(Field(node, "right"), depth - 1, out string? right, out bool rightRooted) && !rightRooted &&
            (!rooted || !IsCodeDirectory(Field(node, "left")) || right!.StartsWith('/')))
        {
            value = left + right;
            return true;
        }
        return false;
    }

    private bool IsCodeDirectory(int node)
    {
        node = Unwrap(node);
        return Kind(node) == "name" && Text(node).Equals("__DIR__", StringComparison.OrdinalIgnoreCase) ||
            Kind(node) == "function_call_expression" && ExactBuiltin(node) == "dirname" &&
            Arguments(node) is [var file] && Kind(file) == "name" && Text(file).Equals("__FILE__", StringComparison.OrdinalIgnoreCase);
    }

    private bool IsConcat(int node) => Kind(node) == "binary_expression" && FieldText(node, "operator") == ".";

    private string? FixedText(int node, int depth = 8, int at = -1)
    {
        node = Unwrap(node);
        if (depth == 0) return null;
        if (StringValue(node) is {} text) return text;
        if (Kind(node) == "variable_name")
        {
            if (at < 0) at = node;
            if (ValueAt(node, at, checkCalls: true) is >= 0 and var value) return FixedText(value, depth - 1);
            if (LastWrite(node, at) is (>= 0 and var write, true) && StableAppend(node, write, at) &&
                FixedText(node, depth - 1, write) is {} prefix && FixedText(Field(write, "right"), depth - 1) is {} tail &&
                prefix.Length + tail.Length <= 16384) return prefix + tail;
        }
        if (IsConcat(node) && FixedText(Field(node, "left"), depth - 1) is {} left && FixedText(Field(node, "right"), depth - 1) is {} right &&
            left.Length + right.Length <= 16384) return left + right;
        return null;
    }

    private bool StableAppend(int node, int write, int at)
    {
        if (Kind(write) != "augmented_assignment_expression" || FieldText(write, "operator") != ".=" ||
            Kind(Field(write, "left")) != "variable_name" || !MandatoryBefore(write, at) || IncludesBetween(write, at).Any()) return false;
        string variable = Text(node);
        int right = Field(write, "right");
        return right >= 0 && !PassedBetween(variable, write, at) && !PassedBetween(variable, write, right, includeNested: true);
    }

    private bool FixedTextAlternatives(int node, int depth)
    {
        if (depth == 0) return false;
        node = Unwrap(node);
        return Kind(node) switch
        {
            "string" or "encapsed_string" => StringValue(node) != null,
            "variable_name" when ValueAt(node, node, checkCalls: true) is >= 0 and var value => FixedTextAlternatives(value, depth - 1),
            "conditional_expression" => FixedTextAlternatives(Field(node, "body"), depth - 1) &&
                FixedTextAlternatives(Field(node, "alternative"), depth - 1),
            "binary_expression" when IsConcat(node) => FixedTextAlternatives(Field(node, "left"), depth - 1) &&
                FixedTextAlternatives(Field(node, "right"), depth - 1),
            _ => false
        };
    }

    private LiteralFact Literal(int node)
    {
        if (FixedText(node) is {} str) return new("known", new StringLiteral(str));
        node = StableValue(node);
        return Kind(node) switch
        {
            "integer" or "float" => new("known", new NumberLiteral(Text(node))),
            "boolean" => new("known", new BooleanLiteral(Text(node).Equals("true", StringComparison.OrdinalIgnoreCase))),
            "null" => new("known", new NullLiteral()),
            _ => UnknownLiteral
        };
    }

    private bool IsWriteTarget(int node)
    {
        foreach (int parent in tree.Ancestors(node))
        {
            if (Kind(parent) is "unset_statement" or "update_expression") return true;
            if (Kind(parent) is "assignment_expression" or "augmented_assignment_expression" or "reference_assignment_expression")
                return Field(parent, "left") is >= 0 and var left && node >= left && node < tree[left].Next;
            if (Kind(parent) == "expression_statement" || IsCallable(Kind(parent))) break;
        }
        return false;
    }

    private static bool Superglobal(string value) => value is "$_GET" or "$_POST" or "$_REQUEST" or "$_COOKIE" or "$_FILES";

    private string? RequestRule(int node, out int role)
    {
        role = -1;
        if (Kind(node) is not ("subscript_expression" or "member_access_expression") || !Valid(node) || IsWriteTarget(node)) return null;
        if (Children(node).ToArray() is not [var receiver, var field]) return null;
        role = field;
        if (Kind(node) == "subscript_expression" && Kind(receiver) == "variable_name" && Text(receiver) is var name &&
            Superglobal(name) && !LastWrite(receiver, node).Found &&
            (!writes.TryGetValue((0, name), out var globals) || globals[0] > node))
            return "php-http-request-data";
        int decode = StableValue(receiver);
        if (Kind(decode) != "function_call_expression" || Resolve(Field(decode, "function"), true) != "json_decode" ||
            Arguments(decode) is not { Length: > 0 } args) return null;
        int body = StableValue(args[0]);
        if (Kind(body) != "function_call_expression" || Resolve(Field(body, "function"), true) != "file_get_contents" ||
            Arguments(body) is not [var input] || StringValue(input) != "php://input") return null;
        bool array = args.Length > 1 && Text(args[1]).Equals("true", StringComparison.OrdinalIgnoreCase);
        bool obj = args.Length == 1 || Text(args[1]).Equals("false", StringComparison.OrdinalIgnoreCase);
        return Kind(node) == "subscript_expression" && array ? "php-http-json-field" :
            Kind(node) == "member_access_expression" && obj && Kind(field) == "name" ? "php-http-json-property" : null;
    }
}
