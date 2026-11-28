namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string SerializationEngine = "mehscan java-serialization-xml-policy 1";
    private const string Mapper = "com.fasterxml.jackson.databind.ObjectMapper";
    private const string Yaml = "org.yaml.snakeyaml.Yaml";
    private const string XStream = "com.thoughtworks.xstream.XStream";
    private const string ObjectInputStream = "java.io.ObjectInputStream";
    private static readonly (string Type, string Factory, string Method, string Family)[] XmlParsers =
    [
        ("javax.xml.parsers.DocumentBuilder", "javax.xml.parsers.DocumentBuilderFactory", "parse", "document-builder"),
        ("javax.xml.parsers.SAXParser", "javax.xml.parsers.SAXParserFactory", "parse", "sax-parser"),
        ("javax.xml.stream.XMLInputFactory", "javax.xml.stream.XMLInputFactory", "createXMLStreamReader", "stax-reader"),
        ("javax.xml.stream.XMLInputFactory", "javax.xml.stream.XMLInputFactory", "createXMLEventReader", "stax-reader"),
        ("javax.xml.transform.Transformer", "javax.xml.transform.TransformerFactory", "transform", "transformer"),
        ("javax.xml.validation.SchemaFactory", "javax.xml.validation.SchemaFactory", "newSchema", "schema-factory"),
        ("org.xml.sax.XMLReader", "org.xml.sax.XMLReader", "parse", "xml-reader")
    ];

    private void CollectSerialization()
    {
        CollectJacksonPolicies();
        foreach (int n in operations)
        {
            if (!Valid(n)) continue;
            if (Kind(n) != "method_invocation") continue;
            int receiver = Receiver(n);
            string method = Operation(n);
            switch (method)
            {
                case "readObject" or "readUnshared" when Instance(receiver, ObjectInputStream):
                    Deserialization(n, "native-object-deserialization", "java-native", ConstructorInput(receiver), executable: true);
                    break;
                case "setObjectInputFilter" when Instance(receiver, ObjectInputStream):
                    SerializationControl(n, "object-input-filter-control", "java-native", "object-input-filter");
                    break;
                case "readObject" when Instance(receiver, "java.beans.XMLDecoder"):
                    Deserialization(n, "xml-decoder-deserialization", "xml-decoder", ConstructorInput(receiver), executable: true);
                    break;
                case "readValue" or "readTree" or "activateDefaultTyping" or "enableDefaultTyping" or "setDefaultTyping" or "registerSubtypes" or "setPolymorphicTypeValidator" when Instance(receiver, Mapper):
                    Jackson(n, method);
                    break;
                case "load" or "loadAs" or "loadAll" when Instance(receiver, Yaml):
                    SnakeYaml(n, receiver);
                    break;
                case "fromXML" or "allowTypes" or "allowTypesByWildcard" or "addPermission" when Instance(receiver, XStream):
                    XStreamOperation(n, method);
                    break;
                default:
                    if (method is "parse" or "createXMLStreamReader" or "createXMLEventReader" or "transform" or "newSchema") XmlInputs(n, receiver, method);
                    if (method is "setFeature" or "setAttribute" or "setProperty" or "setXIncludeAware" or "setExpandEntityReferences")
                        XmlConfiguration(n, receiver, method);
                    break;
            }
        }
    }

    private int ConstructorInput(int n, int depth = 0)
    {
        if (depth >= 5) return -1;
        if (Lookup(n) is {} binding && Stable(binding, n)) return ConstructorInput(binding.Value, depth + 1);
        return Kind(n) == "object_creation_expression" ? Named(Field(n, "arguments")).FirstOrDefault(-1) : -1;
    }

    private void Deserialization(int n, string rule, string family, int payload, bool executable, int target = -1, string[]? related = null)
    {
        List<string> tags = ["deserialization", family, executable ? "loader-capability:executable-object" : "loader-capability:structured-data", "deserialization-input:bytes-or-text"];
        if (executable && payload >= 0 && Literal(payload).State != "known") tags.AddRange(["review-origin:decision-critical", "review-language:java"]);
        if (executable && family is "java-native" or "xstream" or "xml-decoder") tags.Insert(2, "object-graph");
        if (family == "jackson") tags.Insert(2, "typed-receiver");
        var operands = new Dictionary<string, int>();
        if (payload >= 0) operands.Add("payload", payload);
        Add(n, "java-" + rule, "sink", "deserialization", operands, ["CWE-502"], [.. tags], "high", SerializationEngine, related: related);
        if (Kind(target) == "class_literal" && !IsJavaObject(target))
            SerializationControl(n, family + "-fixed-target-control", family, "fixed-target", new() { ["type"] = target });
    }

    private void SerializationControl(int n, string rule, string family, string policy, Dictionary<string, int>? operands = null) =>
        Add(n, "java-" + rule, "validation", "deserialization_restriction", operands ?? [], ["CWE-502"],
            ["deserialization", family, policy], "high", SerializationEngine);

    private void SerializationPolicy(int n, string rule, string family, string policy) =>
        Add(n, "java-" + rule, "security_configuration", "deserialization", [], ["CWE-502"],
            ["deserialization", family, policy], "high", SerializationEngine);

    private void Jackson(int n, string method)
    {
        if (method is "readValue" or "readTree")
        {
            int[] args = Args(n);
            if (args.Length != 0)
                Deserialization(n, "jackson-object-deserialization", "jackson", args[0], executable: false, target: args.Length >= 2 ? args[1] : -1, related: MapperControls(n));
        }
        else if (method == "registerSubtypes")
        {
            int[] args = Args(n);
            if (args.Length != 0 && args.All(arg => Kind(arg) == "class_literal" && !IsJavaObject(arg)))
                SerializationControl(n, "jackson-named-subtype-control", "jackson", "named-subtype-allowlist");
        }
        else if (method != "setPolymorphicTypeValidator")
            SerializationPolicy(n, "jackson-default-typing-enabled", "jackson", "polymorphic-default-typing");
    }

    private void SnakeYaml(int n, int receiver)
    {
        int[] args = Args(n);
        if (args.Length > 0) Deserialization(n, "snakeyaml-load", "snakeyaml", args[0], executable: true, target: args.Length >= 2 ? args[1] : -1);
        int constructor = ConstructorInput(receiver);
        if (Instance(constructor, "org.yaml.snakeyaml.constructor.SafeConstructor"))
            SerializationControl(n, "snakeyaml-safe-constructor-control", "snakeyaml", "safe-constructor");
        else if (args.Length > 0)
            SerializationPolicy(n, "snakeyaml-constructor-policy-not-observed", "snakeyaml", "constructor-policy-review");
    }

    private void XStreamOperation(int n, string method)
    {
        if (method == "fromXML" && Args(n) is [int payload, ..])
            Deserialization(n, "xstream-object-deserialization", "xstream", payload, executable: true);
        else if (method is "allowTypes" or "allowTypesByWildcard")
            SerializationControl(n, "xstream-type-allowlist-control", "xstream", "type-allowlist");
        else if (method == "addPermission" && Args(n) is [int permission])
        {
            if (IsConstant(permission, "com.thoughtworks.xstream.security.NoTypePermission", "NONE"))
                SerializationControl(n, "xstream-deny-all-control", "xstream", "deny-all-baseline");
            else if (IsConstant(permission, "com.thoughtworks.xstream.security.AnyTypePermission", "ANY"))
                SerializationPolicy(n, "xstream-any-type-permission", "xstream", "any-type-permission");
        }
    }

    private void XmlConfiguration(int n, int receiver, string method)
    {
        if (!XmlParsers.Any(p => Instance(receiver, p.Factory) || Instance(receiver, p.Type)) || Args(n) is not [int property, .. var rest]) return;
        if (!XmlHardening(method, property, rest)) return;
        Add(n, "java-xml-external-access-restriction-control", "validation", "xml_parsing", [], ["CWE-611"],
            ["xml", "external-entity", "explicit-hardening"], "high", SerializationEngine);
    }

    private bool XmlHardening(string method, int property, int[] rest)
    {
        if (method is "setXIncludeAware" or "setExpandEntityReferences")
            return Literal(property).Value is BooleanLiteral { Value: false };
        if (rest.Length == 0) return false;
        string setting = (Literal(property).Value as StringLiteral)?.Value ?? Text(property);
        var value = Literal(rest[0]).Value;
        return method switch
        {
            "setFeature" => setting.EndsWith("/disallow-doctype-decl", StringComparison.Ordinal) && value is BooleanLiteral { Value: true } ||
                (setting.EndsWith("/external-general-entities", StringComparison.Ordinal) || setting.EndsWith("/external-parameter-entities", StringComparison.Ordinal)) && value is BooleanLiteral { Value: false },
            "setProperty" or "setAttribute" => (setting.Contains("ACCESS_EXTERNAL_", StringComparison.Ordinal) || setting.Contains("/accessExternal", StringComparison.Ordinal)) &&
                value is StringLiteral { Value.Length: 0 } || (setting.Contains("SUPPORT_DTD", StringComparison.Ordinal) || setting.Contains("IS_SUPPORTING_EXTERNAL_ENTITIES", StringComparison.Ordinal)) && value is BooleanLiteral { Value: false },
            _ => false
        };
    }

    private void XmlInputs(int n, int receiver, string method)
    {
        foreach (var parser in XmlParsers)
        {
            if (method != parser.Method || !Instance(receiver, parser.Type) || Args(n) is not [int input, ..]) continue;
            var roles = new Dictionary<string, int> { ["payload"] = input };
            string[] tags = ["xml", "external-entity", parser.Family];
            Add(n, "java-xml-parser-input", "sink", "xml_parsing", roles, ["CWE-611"], tags, "high", SerializationEngine);
            int factory = XmlFactory(receiver, 0);
            if (factory < 0 || !XmlControlBefore(factory, n))
                Add(n, "java-xml-external-access-policy-not-observed", "security_configuration", "xml_parsing", roles, ["CWE-611"],
                    [.. tags, "hardening-not-observed"], "high", SerializationEngine);
            break;
        }
    }

    private int XmlFactory(int node, int depth)
    {
        if (depth >= 5) return -1;
        if (Lookup(node) is {} binding && Stable(binding, node))
            return Operation(binding.Value) is "newDocumentBuilder" or "newSAXParser" or "newTransformer" ? Receiver(binding.Value) : node;
        return Operation(node) is "newDocumentBuilder" or "newSAXParser" or "newTransformer" ? Receiver(node) : -1;
    }

    private bool XmlControlBefore(int factory, int sink)
    {
        foreach (int n in operations)
        {
            if (n >= sink) break;
            if (Method(n) != Method(sink) || !SameValue(Receiver(n), factory) || Guarded(n)) continue;
            int[] args = Args(n);
            if (args.Length > 0 && XmlHardening(Operation(n), args[0], args[1..])) return true;
        }
        return false;
    }
}
