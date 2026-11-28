namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string StandaloneEngine = "mehscan csharp-standalone-boundaries 1";
    private const string ConsoleInput = "csharp-console-readline-source", CodeDom = "csharp-codedom-source-compilation",
        FastJson = "csharp-fastjson-unrestricted-deserialization", RestrictedJson = "csharp-fastjson-type-restriction-control",
        Pickler = "csharp-fspickler-deserialization", ProcessFile = "csharp-process-start-info-executable",
        ProcessArgs = "csharp-process-start-info-arguments", Smo = "csharp-smo-command-text";
    public static readonly string[] StandaloneRuleIds = [ConsoleInput, CodeDom, FastJson, RestrictedJson, Pickler, ProcessFile, ProcessArgs, Smo];

    public void CollectStandalone()
    {
        bool console = tree.Source.IndexOf("ReadLine"u8) >= 0 && tree.Source.IndexOf("Console"u8) >= 0;
        bool compiler = usings.Contains("usingMicrosoft.CodeDom.Providers.DotNetCompilerPlatform;");
        bool json = usings.Contains("usingfastJSON;"), pickler = usings.Contains("usingMBrace.FsPickler.Json;");
        bool smo = usings.Contains("usingMicrosoft.SqlServer.Management.Smo;") && usings.Contains("usingMicrosoft.SqlServer.Management.Common;");
        if (!console && !compiler && !json && !pickler && !smo) return;
        HashSet<string> factories = new(StringComparer.Ordinal);
        if (compiler || json || pickler || smo)
        {
            for (int n = 0; n < tree.Count; n++)
            {
                if (Kind(n) is "class_declaration" or "struct_declaration")
                {
                    switch (Name(n)) { case "CSharpCodeProvider": compiler = false; break; case "JSON": json = false; break;
                        case "FsPickler": pickler = false; break; case "Server": smo = false; break; }
                }
                if (pickler && Kind(n) == "variable_declarator" && Compact(Text(Initializer(n))) == "FsPickler.CreateJsonSerializer()")
                    factories.Add(Name(n));
            }
            if (compiler) compiler = creations.Any(n => Terminal(Compact(Text(tree.Field(n, "type")))) == "CSharpCodeProvider");
        }
        List<int> inputs = [];
        foreach (int n in invocations)
        {
            int fn = tree.Field(n, "function");
            string target = Compact(Text(fn));
            if (console && target is "System.Console.ReadLine" or "Console.ReadLine") inputs.Add(n);
            else if (compiler && target.EndsWith(".CompileAssemblyFromSource", StringComparison.Ordinal))
            {
                int code = Named(tree.Field(n, "arguments")).LastOrDefault(-1);
                if (code < 0) continue;
                List<string> tags = ["codedom", "compiler", "dynamic-code"];
                string text = Text(code).Trim();
                var literal = Literal(code);
                if (DynamicOperand(text, literal)) tags.Add("review-origin:decision-critical");
                else if (ReviewLanguageOperand(text, literal)) tags.AddRange(["review-origin:decision-critical", "review-language:csharp"]);
                AddObservation(n, code, CodeDom, "sink", "dynamic_code_execution", "code", ["CWE-94"], [.. tags], StandaloneEngine);
            }
            else if (json && target == "JSON.ToObject")
            {
                var args = Named(tree.Field(n, "arguments")).Take(2).ToArray();
                if (args.Length < 2) continue;
                string opts = Compact(Text(args[1]));
                if (opts.Contains("BadListTypeChecking=false", StringComparison.Ordinal))
                    Loader(n, args[0], FastJson, ["fastjson", "type-restriction-disabled", "deserialization"]);
                else if (opts.Contains("BadListTypeChecking=true", StringComparison.Ordinal))
                    AddObservation(n, args[0], RestrictedJson, "validation", "deserialization_restriction", "payload", ["CWE-502"],
                        ["fastjson", "type-restriction-enabled", "control"], StandaloneEngine);
            }
            else if (pickler && factories.Any(name => target.StartsWith(name + ".Deserialize", StringComparison.Ordinal)))
            {
                int payload = Named(tree.Field(n, "arguments")).FirstOrDefault(-1);
                if (payload >= 0) Loader(n, payload, Pickler, ["fspickler", "object-graph", "deserialization"]);
            }
            else if (smo && target.EndsWith(".ConnectionContext.ExecuteNonQuery", StringComparison.Ordinal))
            {
                int query = Named(tree.Field(n, "arguments")).FirstOrDefault(-1);
                if (query >= 0) AddSqlQuery(n, query, Smo, ["sql", "smo", "command-text"]);
            }
        }
        if (inputs.Count == 0) return;
        if (usings.Contains("usingSystem.Diagnostics;") || tree.Source.IndexOf("System.Diagnostics.Process"u8) >= 0) CollectConsoleProcess(inputs);
        var affected = Evidence.Where(e => e.Kind == "sink" && e.Provenance.Engine != "mehscan filesystem-api-modes 1" && e.Capability is "database_query" or "process_execution" or
            "dynamic_code_execution" or "deserialization" or "filesystem_read" or "filesystem_write").Select(e => e.EnclosingSymbol).OfType<string>().ToHashSet(StringComparer.Ordinal);
        foreach (int n in inputs)
        {
            int owner = EnclosingMethod(n);
            if (owner < 0 || !affected.Contains(Name(owner))) continue;
            if (tree.Ancestors(n).Any(i => Kind(i) == "object_creation_expression" && Terminal(Compact(Text(tree.Field(i, "type")))) == "SqlParameter" ||
                Kind(i) == "invocation_expression" && Compact(Text(tree.Field(i, "function"))).EndsWith(".Parameters.Add", StringComparison.Ordinal))) continue;
            AddObservation(n, n, ConsoleInput, "source", "external_input", "value", ["CWE-20"], ["console", "process-input", "externally-controlled"], StandaloneEngine);
        }

        void Loader(int node, int value, string rule, List<string> tags)
        {
            AddLoaderTags(Text(value), Literal(value), tags);
            AddObservation(node, value, rule, "sink", "deserialization", "payload", ["CWE-502"], [.. tags], StandaloneEngine);
        }
    }

    private void CollectConsoleProcess(List<int> inputs)
    {
        var startInfos = new HashSet<string>(StringComparer.Ordinal);
        for (int n = 0; n < tree.Count; n++)
        {
            switch (Kind(n))
            {
                case "variable_declarator":
                    int type = tree.Field(tree[n].Parent, "type");
                    string declared = Terminal(Compact(Text(type)));
                    if (declared == "ProcessStartInfo" || declared == "var" && IsStart(tree.Field(n, "value"))) startInfos.Add(Name(n));
                    break;
                case "assignment_expression":
                    int lhs = tree.Field(n, "left"), rhs = tree.Field(n, "right");
                    string left = Compact(Text(lhs));
                    int dot = left.LastIndexOf('.');
                    string property = left[(dot + 1)..];
                    if (property is "FileName" or "Arguments" && ContainsInput(rhs) &&
                        (dot >= 0 ? startInfos.Contains(left[..dot]) : tree.Ancestors(n).Any(IsStart)))
                        Observe(n, rhs, property == "FileName", false);
                    if (IsStart(rhs)) startInfos.Add(left);
                    break;
                case "object_creation_expression" when IsStart(n):
                    var args = Named(tree.Field(n, "arguments")).Take(2).ToArray();
                    for (int i = 0; i < args.Length; i++)
                        if (ContainsInput(args[i])) Observe(n, args[i], i == 0, i == 1 && Shell(Text(args[0])));
                    break;
            }
        }
        bool IsStart(int n) => Kind(n) == "object_creation_expression" && Terminal(Compact(Text(tree.Field(n, "type")))) == "ProcessStartInfo";
        bool ContainsInput(int n)
        {
            if (n < 0) return false;
            int i = inputs.BinarySearch(n);
            return i >= 0 || ~i < inputs.Count && inputs[~i] < tree[n].Next;
        }
        static bool Shell(string expression)
        {
            string path = expression.Trim().TrimStart('@').Trim('"').Replace('\\', '/');
            return path[(path.LastIndexOf('/') + 1)..].ToLowerInvariant() is "cmd" or "cmd.exe" or "powershell" or
                "powershell.exe" or "pwsh" or "pwsh.exe" or "sh" or "bash" or "zsh";
        }
        void Observe(int node, int value, bool executable, bool shell)
        {
            List<string> tags = ["process", "process-start-info", "dynamic-value"];
            if (shell) tags.Add("shell-command-text");
            string text = Text(value).Trim();
            var literal = Literal(value);
            bool marked = (shell || executable) && DynamicOperand(text, literal);
            if (marked) tags.Add("review-origin:decision-critical");
            tags.Add(shell ? "process-invocation:shell-command" : "process-invocation:executable-selection");
            if (!marked && (shell || executable) && ReviewLanguageOperand(text, literal)) tags.AddRange(["review-origin:decision-critical", "review-language:csharp"]);
            var item = AddObservation(node, value, executable ? ProcessFile : ProcessArgs, "sink", "process_execution", executable ? "command" : "arguments",
                ["CWE-78"], [.. tags], StandaloneEngine);
            if (shell)
            {
                item.Captures!.Add("shell_command", Capture(value));
                item.Context.Literals!.Add("shell_command", literal);
            }
        }
    }
}
