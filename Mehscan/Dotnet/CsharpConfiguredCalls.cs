namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string JsonConvertSink = "csharp-jsonnet-typename-deserialization", JsonInstance = "csharp-jsonnet-instance-typename-deserialization",
        XmlExternal = "csharp-xmldocument-external-resolver", XmlInert = "csharp-xmldocument-null-resolver-control",
        XmlReaderSink = "csharp-xmlreader-external-entity", PowerShellSink = "csharp-powershell-addscript";
    public static readonly string[] ConfiguredCallIds = [JsonConvertSink, JsonInstance, XmlExternal, XmlInert, XmlReaderSink, PowerShellSink];

    public void CollectConfiguredCalls()
    {
        bool json = Imports("Newtonsoft.Json"), xml = Imports("System.Xml"), shell = Imports("System.Management.Automation");
        if (!json && !xml && !shell && tree.Source.IndexOf("Newtonsoft"u8) < 0 && tree.Source.IndexOf("XmlReader"u8) < 0 &&
            tree.Source.IndexOf("PowerShell"u8) < 0) return;
        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            if (Kind(fn) != "member_access_expression") continue;
            string method = Name(fn);
            if (method is not ("DeserializeObject" or "Deserialize" or "LoadXml" or "Load" or "Create" or "AddScript")) continue;
            string target = Compact(Text(fn));
            string receiver = Text(tree.Field(fn, "expression")).Trim();
            int[] args = [.. ArgumentValues(call).Take(2)];
            if (args.Length == 0) continue;
            string? rule = method switch
            {
                "DeserializeObject" when target.EndsWith("JsonConvert.DeserializeObject", StringComparison.Ordinal) && args.Length == 2 &&
                    (json || target.StartsWith("Newtonsoft.Json.", StringComparison.Ordinal)) && JsonSettings(call, args[1]) => JsonConvertSink,
                "Deserialize" when json && Identifier(receiver) && JsonSettingsState(call, receiver, true) => JsonInstance,
                "Load" or "LoadXml" when xml && Identifier(receiver) && ConfiguredReceiver(call, receiver, "XmlDocument") =>
                    XmlSettingsState(call, receiver, false) switch { true => XmlExternal, false => XmlInert, null => null },
                "Create" when target.EndsWith("XmlReader.Create", StringComparison.Ordinal) && args.Length == 2 &&
                    (xml || target.StartsWith("System.Xml.", StringComparison.Ordinal)) && XmlSettings(call, args[1]) => XmlReaderSink,
                "AddScript" when (shell || target.StartsWith("System.Management.Automation.PowerShell", StringComparison.Ordinal)) && Invoked(call, receiver) => PowerShellSink,
                _ => null
            };
            if (rule == null) continue;
            List<string> tags = rule switch
            {
                JsonConvertSink => ["deserialization", "jsonnet", "typenamehandling", "object-graph"],
                JsonInstance => ["deserialization", "jsonnet", "instance-serializer", "typenamehandling", "object-graph", "verify-serialization-binder"],
                XmlReaderSink => ["xml", "xxe", "dtd", "external-entity"],
                XmlExternal or XmlInert => ["xml", "xxe", "xmldocument", rule == XmlExternal ? "external-resolver" : "null-resolver"],
                _ => ["dynamic-code", "powershell", "addscript"]
            };
            bool loader = rule is JsonConvertSink or JsonInstance, script = rule == PowerShellSink;
            if (loader) AddLoaderTags(Text(args[0]), Literal(args[0]), tags);
            if (script && DynamicOperand(Text(args[0]).Trim(), Literal(args[0]))) tags.Add("review-origin:decision-critical");
            else if (script && ReviewLanguageOperand(Text(args[0]).Trim(), Literal(args[0]))) tags.AddRange(["review-origin:decision-critical", "review-language:csharp"]);
            var evidence = AddObservation(call, args[0], rule, rule == XmlInert ? "validation" : "sink", loader ? "deserialization" : script ? "dynamic_code_execution" : "xml_parsing",
                script ? "code" : "payload", [loader ? "CWE-502" : script ? "CWE-94" : "CWE-611"], [.. tags], "mehscan csharp-mainstream-summary 1",
                "medium", includeLiteral: rule != XmlInert);
            if (rule is JsonConvertSink or XmlReaderSink) AddLiteralCapture(evidence, "settings", args[1]);
            if (script) AddLiteralCapture(evidence, "script_api", call);
        }
    }

    private bool JsonSettings(int site, int value)
    {
        string text = Compact(Text(value));
        return DangerousTypeNames(text) || Identifier(text) && JsonSettingsState(site, text, false);
    }

    private static bool DangerousTypeNames(string text) => text.Contains("TypeNameHandling=TypeNameHandling.All") ||
        text.Contains("TypeNameHandling=TypeNameHandling.Auto") || text.Contains("TypeNameHandling=TypeNameHandling.Objects") ||
        text.Contains("TypeNameHandling=TypeNameHandling.Arrays");

    private bool JsonSettingsState(int site, string name, bool instance)
    {
        bool dangerous = false;
        foreach (int n in SettingsEvents(site, name))
        {
            if (Kind(n) == "assignment_expression")
            {
                if (Compact(Text(tree.Field(n, "left"))) == name + ".TypeNameHandling")
                    dangerous = DangerousTypeNames("TypeNameHandling=" + Compact(Text(tree.Field(n, "right"))));
                continue;
            }
            string text = Compact(Text(n));
            if (instance ? text.Contains("newJsonSerializer") : CreatesType(n, "JsonSerializerSettings")) dangerous = DangerousTypeNames(text);
            else if (instance)
            {
                for (int c = n + 1; c < tree[n].Next; c++)
                    if (Kind(c) == "invocation_expression" && Compact(Text(tree.Field(c, "function"))).EndsWith("JsonSerializer.Create", StringComparison.Ordinal) &&
                        ArgumentValues(c).FirstOrDefault(-1) is int value && value >= 0) { dangerous = JsonSettings(site, value); break; }
            }
        }
        return dangerous;
    }

    private bool XmlSettings(int site, int value)
    {
        string text = Compact(Text(value));
        return text.Contains("DtdProcessing=DtdProcessing.Parse") && text.Contains("XmlResolver=") && !text.Contains("XmlResolver=null") ||
            Identifier(text) && XmlSettingsState(site, text, true) == true;
    }

    private bool? XmlSettingsState(int site, string name, bool reader)
    {
        bool? resolver = null;
        bool parseDtd = false;
        foreach (int n in SettingsEvents(site, name))
        {
            if (Kind(n) == "variable_declarator")
            {
                if (reader && !CreatesType(n, "XmlReaderSettings")) continue;
                string text = Compact(Text(n));
                if (reader)
                {
                    parseDtd = text.Contains("DtdProcessing=DtdProcessing.Parse");
                    resolver = null;
                }
                if (text.Contains("XmlResolver=")) resolver = !text.Contains("XmlResolver=null");
            }
            else
            {
                string left = Compact(Text(tree.Field(n, "left")));
                if (left == name + ".XmlResolver") resolver = Compact(Text(tree.Field(n, "right"))) != "null";
                else if (reader && left == name + ".DtdProcessing") parseDtd = Compact(Text(tree.Field(n, "right"))) == "DtdProcessing.Parse";
            }
        }
        return reader ? parseDtd && resolver == true : resolver;
    }

    private IEnumerable<int> SettingsEvents(int site, string name)
    {
        int scope = FlowScope(site);
        for (int n = scope; n < site; n++)
            if (tree[n].Start < tree[site].Start && (Kind(n) == "assignment_expression" ||
                Kind(n) == "variable_declarator" && Name(n) == name && DatabaseLocalVisible(n, site))) yield return n;
    }

    private bool CreatesType(int node, string name)
    {
        for (int n = node + 1; n < tree[node].Next; n++)
            if (Kind(n) == "object_creation_expression" && Terminal(Text(tree.Field(n, "type")).Trim().TrimEnd('?')) == name) return true;
        return false;
    }

    private bool ConfiguredReceiver(int site, string name, string type)
    {
        int scope = FlowScope(site);
        foreach (int n in ReceiverDeclarations(name))
        {
            if (n >= site) break;
            if (n < scope) continue;
            if (Kind(n) == "parameter" && Terminal(ParameterType(n)) == type) return true;
            if (Kind(n) == "variable_declarator" && DatabaseLocalVisible(n, site) &&
                (Terminal(TypeName(Text(tree.Field(tree[n].Parent, "type")))) == type || CreatesType(n, type) ||
                 type == "PowerShell" && Compact(Text(n)).Contains("=PowerShell.Create()"))) return true;
        }
        return false;
    }

    private bool Invoked(int call, string receiver)
    {
        if (tree.Ancestors(call).TakeWhile(a => Kind(a) is not ("expression_statement" or "block" or "method_declaration"))
            .Any(a => Kind(a) == "invocation_expression" && Compact(Text(tree.Field(a, "function"))).EndsWith(".Invoke", StringComparison.Ordinal))) return true;
        if (!Identifier(receiver) || !ConfiguredReceiver(call, receiver, "PowerShell")) return false;
        var suffix = tree.Source[tree[call].End..tree[FlowScope(call)].End];
        return Compact(System.Text.Encoding.UTF8.GetString(suffix)).Contains(receiver + ".Invoke(");
    }
}
