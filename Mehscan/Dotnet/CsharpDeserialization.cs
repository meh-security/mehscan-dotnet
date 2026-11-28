namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private sealed record Serializer(string Type, string Tag, string[] Methods)
    {
        public string Rule => $"csharp-{Tag}-deserialization";
    }
    private static readonly Serializer[] Serializers =
    [
        new("System.Runtime.Serialization.Formatters.Binary.BinaryFormatter", "binaryformatter",
            ["Deserialize", "UnsafeDeserialize", "UnsafeDeserializeMethodResponse"]),
        new("System.Runtime.Serialization.Formatters.Soap.SoapFormatter", "soapformatter", ["Deserialize"]),
        new("System.Runtime.Serialization.NetDataContractSerializer", "netdatacontractserializer", ["Deserialize", "ReadObject"]),
        new("System.Web.UI.LosFormatter", "losformatter", ["Deserialize"]),
        new("System.Web.UI.ObjectStateFormatter", "objectstateformatter", ["Deserialize"])
    ];
    private const string Inactive = "csharp-legacy-deserializer-nonexecuting-runtime-context";
    private const string TypedJson = "csharp-system-text-json-typed-deserialization-context";
    private const string XmlSource = "csharp-request-xml-type-selector", XmlSink = "csharp-xmlserializer-dynamic-type-deserialization";
    public static readonly string[] SerializerRuleIds = [.. Serializers.Select(s => s.Rule), Inactive, TypedJson, XmlSource, XmlSink];
    private readonly Dictionary<(string Actual, string Canonical), bool> resolvedTypes = [];
    private readonly Dictionary<int, DotnetEvidence> serializerObservations = [];
    private Dictionary<string, List<int>>? receiverDeclarations;

    public void CollectSerializers(DotnetProjects projects)
    {
        if (tree.Source.IndexOf("Deserialize"u8) < 0 && tree.Source.IndexOf("ReadObject"u8) < 0) return;
        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            if (Kind(fn) != "member_access_expression") continue;
            string name = Name(fn);
            if (!name.Contains("Deserialize", StringComparison.Ordinal) && name != "ReadObject") continue;
            int payload = FirstArgument(call), receiver = tree.Field(fn, "expression");
            if (payload < 0 || receiver < 0) continue;
            if (Compact(name).StartsWith("Deserialize<", StringComparison.Ordinal) &&
                TypeIs(Text(receiver), "System.Text.Json.JsonSerializer"))
            {
                SerializationObservation(call, payload, TypedJson, "validation", null,
                    ["deserialization", "system-text-json", "typed-contract", "not-inherently-cwe-502"]);
                continue;
            }
            foreach (var serializer in Serializers)
            {
                if (!serializer.Methods.Contains(name) || !ReceiverIs(call, receiver, serializer.Type)) continue;
                string applicability = projects.Applicability(file.Relative, serializer.Tag == "binaryformatter");
                bool active = applicability != "non-executing";
                SerializationObservation(call, payload, active ? serializer.Rule : Inactive,
                    active ? "sink" : "security_configuration", active ? ["CWE-502"] : null,
                    ["deserialization", "dangerous-object-graph", serializer.Tag, "runtime-applicability:" + applicability]);
                break;
            }
        }
        if (tree.Source.IndexOf("GetAttribute"u8) >= 0 && tree.Source.IndexOf("XmlSerializer"u8) >= 0) CollectXmlSelectors();
    }

    private int Initializer(int n)
    {
        int value = tree.Field(n, "value");
        return value >= 0 ? value : Named(n).LastOrDefault(-1);
    }
    private int FirstArgument(int call)
    {
        int arg = Named(tree.Field(call, "arguments")).FirstOrDefault(-1);
        return Kind(arg) == "argument" ? Named(arg).LastOrDefault(arg) : arg;
    }
    private bool TypeIs(string observed, string canonical)
    {
        string actual = Compact(observed);
        if (actual == canonical) return true;
        if (resolvedTypes.TryGetValue((actual, canonical), out bool resolves)) return resolves;
        int dot = canonical.LastIndexOf('.');
        string ns = canonical[..dot], shortName = canonical[(dot + 1)..];
        resolves = actual == shortName && !declaredTypes.Contains(shortName) && Imports(ns);
        if (!resolves)
            foreach (var directive in usings)
            {
                int split = directive.IndexOf('=');
                if (split < 0 || !directive.EndsWith(';')) continue;
                string alias = directive[(directive.StartsWith("globalusing", StringComparison.Ordinal) ? 11 : 5)..split];
                string target = directive[(split + 1)..^1];
                if (target == canonical && actual == alias || target == ns && actual == alias + "." + shortName)
                {
                    resolves = true;
                    break;
                }
            }
        return resolvedTypes[(actual, canonical)] = resolves;
    }

    private bool ReceiverIs(int site, int receiver, string canonical)
    {
        if (Kind(receiver) == "object_creation_expression") return TypeIs(Text(tree.Field(receiver, "type")), canonical);
        string name = Text(receiver).Trim();
        if (!Identifier(name)) return false;
        int scope = tree.Ancestors(site).FirstOrDefault(n => Callable(Kind(n)) || Kind(n) == "anonymous_method_expression");
        if (receiverDeclarations == null)
        {
            receiverDeclarations = new(StringComparer.Ordinal);
            for (int n = 0; n < tree.Count; n++)
            {
                if (Kind(n) is not ("parameter" or "variable_declarator")) continue;
                string declared = Name(n);
                if (!receiverDeclarations.TryGetValue(declared, out var nodes)) receiverDeclarations.Add(declared, nodes = []);
                nodes.Add(n);
            }
        }
        if (!receiverDeclarations.TryGetValue(name, out var declarations)) return false;
        foreach (int n in declarations)
        {
            if (n >= site) break;
            if (n < scope) continue;
            string kind = Kind(n);
            if (kind == "parameter")
            {
                if (TypeIs(Text(tree.Field(n, "type")), canonical)) return true;
                continue;
            }
            int block = tree.Ancestors(n).FirstOrDefault(i => Kind(i) is "block" or "for_statement" or "foreach_statement" or
                "using_statement" or "fixed_statement" or "switch_section", -1);
            if (block < 0 || site < block || site >= tree[block].Next) continue;
            if (TypeIs(Text(tree.Field(tree[n].Parent, "type")), canonical)) return true;
            for (int child = n + 1; child < tree[n].Next; child++)
                if (Kind(child) == "object_creation_expression" && TypeIs(Text(tree.Field(child, "type")), canonical)) return true;
        }
        return false;
    }

    private void CollectXmlSelectors()
    {
        foreach (int method in methods)
        {
            string body = Compact(Text(method));
            if (!(body.Contains(".Load(Request.Body)") || body.Contains(".Load(HttpContext.Request.Body)")) || !body.Contains(".SelectNodes(")) continue;
            for (int n = method + 1; n < tree[method].Next; n++)
            {
                if (Kind(n) != "variable_declarator" || !Compact(Text(Initializer(n))).EndsWith(".GetAttribute(\"Type\")", StringComparison.Ordinal)) continue;
                int name = tree.Field(n, "name");
                if (name < 0) continue;
                string selector = Text(name);
                for (int creation = tree[n].Next; creation < tree[method].Next; creation++)
                {
                    if (Kind(creation) != "object_creation_expression" ||
                        Compact(Text(tree.Field(creation, "type"))) is not ("XmlSerializer" or "System.Xml.Serialization.XmlSerializer")) continue;
                    string operand = Compact(Text(FirstArgument(creation)));
                    if (operand != $"Type.GetType({selector})" && operand != $"System.Type.GetType({selector})") continue;
                    string variable = Name(FindAncestor(creation, "variable_declarator"));
                    if (variable.Length == 0 || !body.Contains($"{variable}.Deserialize(") || Allowlisted(method, creation, selector)) continue;
                    var input = SerializationObservation(name, name, XmlSource, "source", ["CWE-20", "CWE-470"],
                        ["http", "xml", "dynamic-type", "attacker-controlled"]);
                    var sink = SerializationObservation(creation, name, XmlSink, "sink", ["CWE-470", "CWE-502"],
                        ["xml", "deserialization", "dynamic-type", "type-get-type"]);
                    if (Usable(input) && Usable(sink) && !InControlFlow(name, FlowScope(name))) AddSerializerPath(input, sink, []);
                }
            }
        }
    }

    private bool Allowlisted(int method, int before, string selector)
    {
        for (int n = method + 1; n < before; n++)
        {
            if (Kind(n) != "if_statement") continue;
            string condition = Compact(Text(tree.Field(n, "condition")));
            if ((condition.Contains(selector + "!=") || condition.Contains($"!AllowedTypes.Contains({selector})") ||
                condition.Contains($"!allowedTypes.Contains({selector})")) && Termination(tree.Field(n, "consequence")) != null) return true;
        }
        return false;
    }

    private DotnetEvidence SerializationObservation(int node, int payload, string rule, string kind, string[]? cwes, List<string> tags)
    {
        // A selector can feed more than one XmlSerializer in the same method.
        if (serializerObservations.TryGetValue(node, out var existing)) return existing;
        var literal = Literal(payload);
        var capture = Capture(payload);
        if (kind == "sink")
        {
            string expression = capture.Text.Trim();
            string text = expression.TrimStart('@');
            bool dynamic = literal.Value is not StringLiteral && !(text.StartsWith('"') && text.EndsWith('"'));
            if (dynamic) tags.Add("review-origin:decision-critical");
            tags.Add("loader-capability:executable-object");
            string value = Compact(capture.Text);
            bool fileContent = value.Contains("readFileSync(") || value.StartsWith("open(", StringComparison.Ordinal) ||
                value.Contains("File.OpenRead(") || value.Contains("Files.newInputStream(");
            tags.Add(fileContent ? "deserialization-input:file-content" : "deserialization-input:bytes-or-text");
            // The shared loader pass also records the language for an interpolated operand,
            // even when its current fragments fold to a single string.
            bool interpolated = expression.Contains('{') && (expression.StartsWith("$\"", StringComparison.Ordinal) ||
                expression.StartsWith("$@\"", StringComparison.Ordinal) || expression.StartsWith("@$\"", StringComparison.Ordinal));
            bool quoted = expression.Length >= 2 && expression[0] is '"' or '\'' or '`' && expression[^1] == expression[0];
            if (!dynamic && (interpolated || literal.Value is not StringLiteral && !quoted))
                tags.AddRange(["review-origin:decision-critical", "review-language:csharp"]);
        }
        var location = source.Locate(tree[node].Start, tree[node].End);
        int owner = tree.Ancestors(node).FirstOrDefault(i => Kind(i) is "method_declaration" or "constructor_declaration" or "local_function_statement", -1);
        var item = new DotnetEvidence(EvidenceId.For(file.Relative, rule, tree[node].Start, tree[node].End), rule, kind,
            rule == XmlSource ? "http_request_data" : "deserialization", location, owner >= 0 ? Name(owner) : null,
            new() { ["payload"] = capture }, cwes, [.. tags], "high", new("ast", "mehscan csharp-legacy-deserialization 1", 1),
            new(false, Reach(node), (regions ??= new(source.Bytes)).At(tree[node].Start, tree[node].End), new() { ["payload"] = literal }));
        serializerObservations.Add(node, item);
        Evidence.Add(item);
        if (kind == "sink" && rule != XmlSink && Usable(item)) LinkSerializerParameters(payload, item);
        return item;
    }
}
