using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string ProcessStart = "csharp-process-start", ResolvedStart = "csharp-process-start-info",
        LaunchApi = "System.Diagnostics.Process.Start", ArgumentSeparation = "csharp-process-argument-separation";
    public static readonly string[] ProcessRuleIds = [ProcessStart, ResolvedStart, ArgumentSeparation];
    private static readonly Lazy<PatternSet<RulePattern>> LaunchPatterns = new(() => RuleCatalog.Compile([Language.Csharp],
        name => name.Replace('\\', '/') == "rules/cwe-78/process-execution.yml", id => id == ProcessStart, includeSymbols: true)[Language.Csharp]);

    private static readonly Lazy<PatternSet<RulePattern>> ArgumentPatterns = new(() => RuleCatalog.Compile([Language.Csharp],
        name => name.Replace('\\', '/') == "rules/cwe-78/process-argument-separation.yml", id => id == ArgumentSeparation)[Language.Csharp]);

    public void CollectProcessLaunches(ImportScope project)
    {
        if (tree.Source.IndexOf("ArgumentList"u8) >= 0)
            foreach (var match in Scanner.Matches(tree, source, ArgumentPatterns.Value, true, null))
                AddCatalogObservation(match);
        if (tree.Source.IndexOf("Start"u8) < 0) return;
        Dictionary<int, Dictionary<string, int>> matched = [];
        foreach (var hit in Scanner.Matches(tree, source, LaunchPatterns.Value, true, null))
        {
            Dictionary<string, int> captures = new(StringComparer.Ordinal);
            foreach (var (role, variable) in hit.Rule.Captures)
                if (hit.Matcher.CaptureFirstNode(variable) is int node) captures.Add(role, node);
            matched.TryAdd(hit.Node, captures);
        }
        var bindingCache = new Dictionary<int, Dictionary<string, List<int>>>();
        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            if ((Kind(fn) == "member_access_expression" ? Name(fn) : Text(fn)) != "Start") continue;
            string observed = Text(fn).Trim(), target = Compact(observed);
            int[] args = [.. Named(tree.Field(call, "arguments"))];
            int info = args.Length == 1 && target.EndsWith("Process.Start", StringComparison.Ordinal) ? FirstArgument(call) :
                args.Length == 0 && target.EndsWith(".Start", StringComparison.Ordinal) ? InstanceInfo(call, target[..^6]) : -1;
            int command = info >= 0 ? Property(call, info, "FileName") : -1;
            bool resolved = command >= 0;
            if (resolved)
            {
                int arguments = Property(call, info, "Arguments");
                if (arguments < 0 && Interpreter(command)) arguments = ListArgument(call, info);
                int shell = Property(call, info, "UseShellExecute");
                Dictionary<string, int> captures = new() { ["command"] = command, ["start_info"] = info };
                List<string> tags = ["command", "process", "process-start-info"];
                if (arguments >= 0) { captures.Add("arguments", arguments); tags.Add("argument-policy"); }
                if (shell >= 0) { captures.Add("shell_policy", shell); if (arguments < 0) tags.Add("shell-policy"); }
                LaunchEvidence(call, ResolvedStart, captures, tags, "mehscan csharp-mainstream-summary 1", "medium", null, false);
            }
            var symbol = OwnedSymbol(project, call, observed, LaunchApi);
            bool raw = matched.TryGetValue(call, out var values);
            if (symbol == null && (!raw || ShadowsApi(observed.Split('.', 2)[0], call))) continue;
            if (values == null)
            {
                values = [];
                if (args.Length > 0) values.Add("command", args[0]);
                if (args.Length > 1) values.Add("arguments", args[1]);
            }
            LaunchEvidence(call, ProcessStart, values, ["command", "process"], raw ? "ast-grep 0.45.1" : "ast-grep 0.45.1 + symbol-normalizer",
                "high", symbol, resolved);
        }

        IEnumerable<int> Prior(int site, string name)
        {
            int scope = FlowScope(site);
            if (!bindingCache.TryGetValue(scope, out var bindings))
            {
                bindings = new(StringComparer.Ordinal);
                for (int n = scope + 1; n < tree[scope].Next; n++)
                {
                    string key;
                    switch (Kind(n))
                    {
                        case "parameter" or "variable_declarator": key = Name(n); break;
                        case "assignment_expression":
                            key = Compact(Text(tree.Field(n, "left"))).Split('.', 2)[0];
                            break;
                        case "invocation_expression":
                            int fn = tree.Field(n, "function");
                            if (Name(fn) != "Add") continue;
                            key = Compact(Text(tree.Field(fn, "expression")));
                            if (!key.EndsWith(".ArgumentList", StringComparison.Ordinal)) continue;
                            key = key[..^13];
                            break;
                        default: continue;
                    }
                    if (!bindings.TryGetValue(key, out var nodes)) bindings.Add(key, nodes = []);
                    nodes.Add(n);
                }
                bindingCache.Add(scope, bindings);
            }
            return bindings.TryGetValue(name, out var candidates) ? candidates.TakeWhile(i => tree[i].Start < tree[site].Start) : [];
        }
        int InstanceInfo(int call, string name)
        {
            if (!Identifier(name)) return -1;
            int info = -1;
            bool typed = false;
            foreach (int n in Prior(call, name))
            {
                if (Kind(n) == "assignment_expression" && Compact(Text(tree.Field(n, "left"))) == name + ".StartInfo") info = tree.Field(n, "right");
                else if (Name(n) == name && Kind(n) is "parameter" or "variable_declarator")
                {
                    int decl = Kind(n) == "parameter" ? n : tree[n].Parent;
                    int creation = Creation(n, "Process");
                    if ((Kind(n) == "parameter" || VisibleLocal(n, call)) && (Terminal(Text(tree.Field(decl, "type")).Trim()) == "Process" || creation >= 0)) typed = true;
                    if (creation >= 0 && InitialProperty(creation, "StartInfo") is int configured && configured >= 0) info = configured;
                }
            }
            return typed ? info : -1;
        }
        int Property(int site, int info, string property)
        {
            if (Kind(info) == "object_creation_expression") return Terminal(Text(tree.Field(info, "type")).Trim()) == "ProcessStartInfo" ? InitialProperty(info, property) : -1;
            string name = Text(info).Trim();
            if (!Identifier(name)) return -1;
            int value = -1;
            foreach (int n in Prior(site, name))
            {
                if (Kind(n) == "variable_declarator" && Name(n) == name && VisibleLocal(n, site))
                {
                    int creation = Creation(n, "ProcessStartInfo");
                    if (creation >= 0 && InitialProperty(creation, property) is int init && init >= 0) value = init;
                }
                else if (Kind(n) == "assignment_expression" && Compact(Text(tree.Field(n, "left"))) == name + "." + property) value = tree.Field(n, "right");
            }
            return value;
        }
        bool VisibleLocal(int n, int site)
        {
            int block = tree.Ancestors(n).FirstOrDefault(i => Kind(i) is "block" or "for_statement" or "foreach_statement" or "using_statement" or "fixed_statement" or "switch_section", -1);
            return block >= 0 && site < tree[block].Next;
        }
        int Creation(int decl, string type)
        {
            for (int n = decl + 1; n < tree[decl].Next; n++)
                if (Kind(n) == "object_creation_expression" && Terminal(Text(tree.Field(n, "type")).Trim()) == type) return n;
            return -1;
        }
        int InitialProperty(int creation, string property)
        {
            if (property == "FileName" && FirstArgument(creation) is int first && first >= 0) return first;
            for (int n = creation + 1; n < tree[creation].Next; n++)
            {
                if (Kind(n) != "assignment_expression") continue;
                string left = Compact(Text(tree.Field(n, "left")));
                if (left == property || left == "this." + property) return tree.Field(n, "right");
            }
            return property == "Arguments" ? ArgumentValues(creation).Skip(1).FirstOrDefault(-1) : -1;
        }
        int ListArgument(int site, int info)
        {
            string name = Text(info).Trim();
            if (!Identifier(name)) return -1;
            bool takeNext = false;
            foreach (int n in Prior(site, name))
            {
                if (Kind(n) != "invocation_expression" || Compact(Text(tree.Field(n, "function"))) != name + ".ArgumentList.Add") continue;
                int arg = FirstArgument(n);
                if (arg < 0) continue;
                if (takeNext) return arg;
                takeNext = ShellSwitch(arg);
            }
            return -1;
        }
    }

    private string? LaunchLiteral(int n)
    {
        string s = Text(n).Trim().TrimStart('@');
        return s.Length >= 2 && s[0] is '"' or '\'' && s[^1] == s[0] ? s[1..^1] : null;
    }

    private bool ShellSwitch(int arg) => LaunchLiteral(arg)?.ToLowerInvariant() is "/c" or "/k" or "-c" or "-command" or "-encodedcommand" or "-file";
    private static string ExecutableName(string s) => s.Replace('\\', '/').Split('/')[^1].ToLowerInvariant();
    private static bool ShellExecutable(string command) => ExecutableName(command) is "cmd" or "cmd.exe" or "powershell" or "powershell.exe" or "pwsh" or "pwsh.exe" or "sh" or "bash" or "zsh";
    private bool Interpreter(int n) => LaunchLiteral(n) is {} text && (ShellExecutable(text) || ExecutableName(text) is "dash" or "ksh");

    private void LaunchEvidence(int call, string rule, Dictionary<string, int> values, List<string> tags, string engine,
        string confidence, ResolvedSymbol? symbol, bool resolved)
    {
        int command = values.GetValueOrDefault("command", -1), args = values.GetValueOrDefault("arguments", -1);
        var literals = values.ToDictionary(kv => kv.Key, kv => Literal(kv.Value));
        bool fixedShell = literals.GetValueOrDefault("command")?.Value is StringLiteral str && ShellExecutable(str.Value);
        bool shell = command >= 0 && LaunchLiteral(command) is {} spelling && ShellExecutable(spelling);
        bool marked = !resolved && (Dynamic(command, "command") || fixedShell && Dynamic(args, "arguments"));
        if (marked) tags.Add("review-origin:decision-critical");
        int payload = args;
        if (shell)
        {
            bool afterSwitch = false;
            foreach (int arg in Named(tree.Field(call, "arguments")))
            {
                if (afterSwitch) { payload = arg; break; }
                afterSwitch = ShellSwitch(arg);
            }
            tags.AddRange(["shell-command-text", "process-invocation:shell-command"]);
            if (payload >= 0) { values["shell_command"] = payload; literals["shell_command"] = Literal(payload); }
        }
        else tags.Add("process-invocation:executable-selection");
        int review = shell && payload >= 0 ? payload : command;
        if (!marked && (review >= 0 && ReviewLanguageOperand(Text(review), Literal(review)) ||
            fixedShell && args >= 0 && ReviewLanguageOperand(Text(args), literals["arguments"]))) tags.AddRange(["review-origin:decision-critical", "review-language:csharp"]);
        int owner = EnclosingMethod(call);
        var item = new DotnetEvidence(EvidenceId.For(file.Relative, rule, tree[call].Start, tree[call].End), rule, "sink", "process_execution",
            source.Locate(tree[call].Start, tree[call].End), owner < 0 ? null : Name(owner), values.Count == 0 ? null : values.ToDictionary(kv => kv.Key, kv => Capture(kv.Value)),
            ["CWE-78"], [.. tags], confidence, new("ast", engine, 1), new(false, Reach(call), (regions ??= new(source.Bytes)).At(tree[call].Start, tree[call].End),
                literals.Count == 0 ? null : literals), SymbolResolution: symbol);
        Evidence.Add(item);
        if (!Usable(item)) return;
        if (command >= 0) LinkInputParameters(command, item);
        if (args >= 0) LinkInputParameters(args, item);

        bool Dynamic(int n, string role) => n >= 0 && DynamicOperand(Text(n).Trim(), literals[role]);
    }
}
