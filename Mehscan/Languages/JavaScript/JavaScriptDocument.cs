using AstGrep;
using System.Text;

namespace Mehscan;

internal sealed partial class JavaScriptDocument(string path, SyntaxTree tree, SourceText source)
{
    private readonly record struct Binding(int Scope, int Declaration, int Value, string? Target, string? Method);
    private readonly Dictionary<string, List<Binding>> bindings = new(StringComparer.Ordinal);
    private readonly HashSet<string> ambiguousLiterals = new(StringComparer.Ordinal);
    private readonly List<int> calls = [], errors = [];
    private readonly Dictionary<(string Rule, int Node), JavaScriptEvidence> observations = [];
    public List<JavaScriptEvidence> Evidence { get; } = [];
    public List<DirectPath> Paths { get; } = [];
    internal bool HasUnsupportedSyntax { get; } = ParseErrors.HasUnsupported(tree);
    private string runtime = "unknown";
    private string Label => tree.Language.ToString().ToLowerInvariant();
    private string Kind(int n) => n < 0 ? "" : tree.KindName(n);
    private string Text(int n) => n < 0 ? "" : Encoding.UTF8.GetString(tree.Text(n));
    private int Field(int n, string name) => tree.Field(n, name);
    private IEnumerable<int> Children(int n) => tree.Children(n).Where(i => tree[i].Named && !tree[i].Extra);
    private Location Location(int n) => source.Locate(tree[n].Start, tree[n].End);
    private SourceMatch Capture(int n) => source.Match(tree[n].Start, tree[n].End, false);
    private static bool Function(string kind) => kind is "function_declaration" or "function_expression" or
        "arrow_function" or "method_definition" or "generator_function" or "generator_function_declaration";
    private int Scope(int n, bool block = false) => tree.Ancestors(n).FirstOrDefault(i =>
        Function(Kind(i)) || block && Kind(i) is ("statement_block" or "catch_clause" or "for_statement" or "for_in_statement"));
    private bool Contains(int parent, int child) => parent >= 0 && child >= parent && child < tree[parent].Next;
    private int Callee(int n) => Field(n, Kind(n) == "new_expression" ? "constructor" : "function");
    private string Member(int n, bool unwrapTypeSyntax = false)
    {
        if (unwrapTypeSyntax) n = RuntimeOperand(n);
        if (Kind(n) is "identifier" or "property_identifier") return Text(n);
        if (Kind(n) != "member_expression") return "";
        var chain = new Stack<string>();
        while (Kind(n) == "member_expression")
        {
            chain.Push(Text(Field(n, "property")));
            n = Field(n, "object");
            if (unwrapTypeSyntax) n = RuntimeOperand(n);
        }
        if (Kind(n) is not ("identifier" or "this" or "super")) return "";
        chain.Push(Text(n));
        return string.Join('.', chain);
    }

    private void Bind(int pattern, int scope, int declaration, int value = -1, string? target = null, string? method = null)
    {
        if (pattern < 0) return;
        switch (Kind(pattern))
        {
            case "identifier" or "shorthand_property_identifier_pattern":
                string name = Text(pattern);
                if (!bindings.TryGetValue(name, out var entries)) bindings.Add(name, entries = []);
                entries.Add(new(scope, declaration, value, target, method));
                break;
            case "object_pattern" or "array_pattern" or "rest_pattern":
                foreach (int child in Children(pattern))
                {
                    int key = Kind(child) == "pair_pattern" ? Field(child, "key") : child;
                    Bind(child, scope, declaration, target: target == null ? null : target + "." + Text(key), method: method);
                }
                break;
            case "pair_pattern": Bind(Field(pattern, "value"), scope, declaration, target: target, method: method); break;
            case "assignment_pattern": Bind(Field(pattern, "left"), scope, declaration); break;
            case "required_parameter" or "optional_parameter": Bind(Field(pattern, "pattern"), scope, declaration); break;
        }
    }

    private Binding? Lookup(string name, int use)
    {
        if (!bindings.TryGetValue(name, out var entries)) return null;
        Binding? result = null;
        foreach (var entry in entries)
            if (Contains(entry.Scope, use) && (result == null || entry.Scope > result.Value.Scope ||
                entry.Scope == result.Value.Scope && entry.Declaration > result.Value.Declaration && entry.Declaration <= use))
                result = entry;
        return result;
    }

    private void Index()
    {
        runtime = RuntimeEnvironment(path, Encoding.UTF8.GetString(source.Bytes));
        for (int n = 0; n < tree.Count; n++)
        {
            string kind = Kind(n);
            if (kind == "identifier" && tree.Ancestors(n).Take(2).Any(i => Kind(i).Contains("parameter"))) ambiguousLiterals.Add(Text(n));
            if (kind == "variable_declarator" && Kind(Field(n, "name")) == "identifier" && !tree.Text(tree[n].Parent).StartsWith("const "u8))
                ambiguousLiterals.Add(Text(Field(n, "name")));
            if (tree[n].Missing || tree[n].Kind == ushort.MaxValue) errors.Add(n);
            if (kind == "class_declaration") Bind(Field(n, "name"), Scope(n, true), n);
            if (Function(kind))
            {
                foreach (int param in Children(Field(n, "parameters"))) Bind(param, n, n);
                Bind(Field(n, "parameter"), n, n);
                Bind(Field(n, "name"), Scope(n, true), n);
            }
            else if (kind == "catch_clause") Bind(Field(n, "parameter"), n, n);
            else if (kind == "import_statement") IndexImport(n);
            else if (kind == "variable_declarator")
            {
                int value = Field(n, "value"), scope = Scope(n, Kind(tree[n].Parent) != "variable_declaration");
                string? module = Require(value);
                Bind(Field(n, "name"), scope, n, value, module, module == null ? null : "alias");
            }
            else if (kind is "assignment_expression" or "augmented_assignment_expression" or "update_expression")
            {
                int target = Field(n, kind == "update_expression" ? "argument" : "left");
                if (Kind(target) == "identifier")
                {
                    if (!writes.TryGetValue(Text(target), out var sites)) writes.Add(Text(target), sites = []);
                    sites.Add(n);
                }
            }
            else if (kind is "call_expression" or "new_expression") calls.Add(n);
        }
    }

    private string? Require(int value)
    {
        int call = Kind(value) == "member_expression" ? Field(value, "object") : value;
        if (Kind(call) != "call_expression" || Text(Callee(call)) != "require") return null;
        int argument = Children(Field(call, "arguments")).FirstOrDefault(-1);
        if (Kind(argument) != "string") return null;
        string module = Module(argument);
        moduleNames.Add(module);
        return call == value ? module : module + "." + Text(Field(value, "property"));
    }

    private string Module(int n)
    {
        var name = Text(n).Trim('\'', '"');
        return name.StartsWith("node:", StringComparison.Ordinal) ? name[5..] : name;
    }

    private void IndexImport(int n)
    {
        int sourceNode = Field(n, "source");
        if (sourceNode < 0) return;
        bool erased = tree.Text(n).StartsWith("import type "u8);
        string module = Module(sourceNode);
        moduleNames.Add(module);
        for (int i = n + 1; i < tree[n].Next; i++)
        {
            if (Kind(i) == "import_specifier")
            {
                int name = Field(i, "name"), alias = Field(i, "alias");
                importedTypes[Text(alias >= 0 ? alias : name)] = module + "." + Text(name);
                if (erased || tree.Text(i).StartsWith("type "u8)) continue;
                Bind(alias >= 0 ? alias : name, 0, n, target: module + "." + Text(name), method: alias >= 0 ? "alias" : "imported_namespace");
            }
            else if (Kind(i) == "identifier" && Kind(tree[i].Parent) is "namespace_import" or "import_clause")
            {
                importedTypes[Text(i)] = module;
                if (!erased) Bind(i, 0, n, target: module, method: Kind(tree[i].Parent) == "namespace_import" ? "alias" : "imported_namespace");
            }
        }
    }

    private string? Enclosing(int n)
    {
        foreach (int parent in tree.Ancestors(n))
        {
            if (!Function(Kind(parent)) || Kind(parent) is "generator_function" or "generator_function_declaration") continue;
            int name = Field(parent, "name");
            if (name >= 0) return Text(name);
            int owner = tree[parent].Parent;
            if (Field(owner, "value") != parent) continue;
            foreach (string field in new[] { "name", "key", "property" })
                if (Field(owner, field) is int key && Kind(key) is "identifier" or "property_identifier") return Text(key);
        }
        return null;
    }

    private (string? Name, string? Method) Resolve(string name, int n)
    {
        if (name.Length == 0) return default;
        int dot = name.IndexOf('.');
        var binding = Lookup(dot < 0 ? name : name[..dot], n);
        if (binding == null) return (name, "fully_qualified");
        if (binding.Value.Target is not {} target)
        {
            // v0.19 accepts a qualified SDK spelling on an injected argument.
            // An assigned or locally constructed receiver has its own identity.
            return dot > 0 && Function(Kind(binding.Value.Declaration)) && name[..dot] is "child_process" or "yaml" or "vm"
                ? (name, "fully_qualified") : default;
        }
        string full = target + (dot < 0 ? "" : name[dot..]);
        return (full, full == name ? "fully_qualified" : binding.Value.Method);
    }

    private string? RuntimeModuleTarget(int callee)
    {
        string name = Member(callee, unwrapTypeSyntax: true);
        if (name.Length == 0) return null;
        int dot = name.IndexOf('.');
        string root = dot < 0 ? name : name[..dot];
        if (Lookup(root, callee) is not { Target: {} target } binding) return null;
        if (Kind(binding.Declaration) != "import_statement" &&
            (Lookup("require", binding.Declaration) != null || writes.GetValueOrDefault("require", []).Any(w => w < binding.Declaration))) return null;
        if (writes.TryGetValue(root, out var mutations) && mutations.Any(w => w < callee && w > binding.Declaration && Lookup(root, w) == binding)) return null;
        return dot < 0 ? target : target + name[dot..];
    }

    private static string RuntimeEnvironment(string path, string source)
    {
        var parts = path.ToLowerInvariant().Split('/');
        bool Imports(params string[] modules) => modules.Any(module => new[] { "'", "\"" }.Any(q =>
            new[] { "from " + q, "require(" + q, "import(" + q }.Any(prefix =>
                source.Contains(prefix + module + q, StringComparison.Ordinal) ||
                source.Contains(prefix + module + (module.EndsWith(':') || module.EndsWith('/') ? "" : "/"), StringComparison.Ordinal))));
        bool Directive(string name) => source.Split('\n').Take(8).Any(line => line.Trim().TrimEnd(';') is var s && (s == "'" + name + "'" || s == "\"" + name + "\""));
        bool browser = parts.Any(s => s is "frontend" or "wwwroot" or "browser" or "public" or "static" or "assets") ||
            Imports("@angular/", "react-dom/client", "@remix-run/react") || Directive("use client") ||
            new[] { "document.", "window.", "navigator.", "localStorage", "sessionStorage", "XMLHttpRequest", "indexedDB", "import.meta.env" }.Any(source.Contains);
        bool server = parts.Any(s => s is "server" or "backend") || Imports("node:", "child_process", "fs", "http", "https", "net", "tls",
            "express", "fastify", "koa", "@nestjs/", "aws-lambda", "@azure/functions", "@vercel/node", "next/server") ||
            Imports("next") && source.Contains("NextApiRequest") || Directive("use server") || source.Contains("__dirname") ||
            source.Contains("__filename") || !browser && source.Contains("process.env");
        return (server, browser) switch { (true, true) => "mixed", (true, false) => "server", (false, true) => "browser", _ => "unknown" };
    }

    public void Collect(PatternSet<RulePattern> rules)
    {
        Index();
        var symbols = rules.Items.Select(r => r.Definition).DistinctBy(r => r.Id)
            .SelectMany(r => r.Symbols.Select(s => (Rule: r, Symbol: s))).ToLookup(v => v.Symbol.Canonical, StringComparer.Ordinal);
        foreach (var hit in Scanner.Matches(tree, source, rules, true, null))
        {
            var rule = hit.Rule.Definition;
            string family = JavaScriptAnalysis.Family(rule.Id);
            if (family == "database-query" && hit.Matcher.CaptureFirstNode("DATABASE") is int db && !AcceptDatabase(db)) continue;
            if (family == "angular-html-trust-bypass" && hit.Matcher.CaptureFirstNode("SANITIZER") is int receiver && !AngularSanitizer(receiver)) continue;
            if (rule.Symbols.Length != 0 && Callee(hit.Node) is int fn && fn >= 0)
            {
                string name = Member(fn);
                var resolved = Resolve(name, hit.Node);
                if (resolved.Name == null || resolved.Name != name && !rule.Symbols.Any(s => s.Canonical == resolved.Name)) continue;
            }
            Dictionary<string, int> captures = [];
            foreach (var (role, variable) in hit.Rule.Captures)
                if (hit.Matcher.CaptureFirstNode(variable) is int captured) captures.Add(role, captured);
            Add(hit.Node, rule, captures, null, false);
        }
        foreach (int call in calls)
        {
            string observed = Member(Callee(call));
            var (name, method) = Resolve(observed, call);
            if (name == null) continue;
            foreach (var (rule, symbol) in symbols[name])
            {
                var resolution = new ResolvedSymbol(name, observed, method!, method == "fully_qualified" ? "exact" : "high");
                if (observations.TryGetValue((rule.Id, call), out var item))
                {
                    observations[(rule.Id, call)] = item with { SymbolResolution = resolution };
                    continue;
                }
                var arguments = Children(Field(call, "arguments")).ToArray();
                var captures = symbol.Captures.Where(c => (uint)c.Value < arguments.Length).ToDictionary(c => c.Key, c => arguments[c.Value]);
                Add(call, rule, captures, resolution, true);
            }
        }
        CollectVmLoaders();
        CollectPasswordChanges();
        CollectIdentity();
        CollectNodePolicy();
        CollectFileOperations();
        CollectStoredContent();
        CollectBrowser();
        CollectMessaging();
        CollectServerless();
        CollectPages();
        CollectNextAuth();
        CollectExpress();
        CollectExpressFileDelivery();
        CollectFileRoles();
        CollectDuplicateKeys();
        CollectRxJs();
        CollectNest();
        CollectFastify();
        CollectMySql();
        CollectGraphQlAndMongo();
        CollectPostgres();
        CollectDynamoDb();
        CollectKnex();
        CollectMongoFind();
    }

    internal void Finish()
    {
        FinalizeSqlEvidence();
        Evidence.AddRange(observations.Values);
        Evidence.Sort((left, right) =>
        {
            int start = left.Location.Start.ByteOffset.CompareTo(right.Location.Start.ByteOffset);
            if (start != 0) return start;
            int rule = string.CompareOrdinal(left.RuleId, right.RuleId);
            return rule != 0 ? rule : string.CompareOrdinal(left.Id, right.Id);
        });
        CollectPaths();
        CollectVmPaths();
    }

    private void Add(int n, RuleDefinition rule, Dictionary<string, int> operands, ResolvedSymbol? symbol, bool normalized)
    {
        if (tree[n].HasError && errors.Any(e => Contains(n, e)) || errors.Any(e => Contains(e, n))) return;
        operandsBySite[(rule.Id, n)] = operands;
        var captures = operands.ToDictionary(p => p.Key, p => Capture(p.Value));
        var facts = operands.ToDictionary(p => p.Key, p => Literal(p.Value));
        List<string> tags = [.. rule.Tags];
        bool Dynamic(string role) => facts.TryGetValue(role, out var value) && value.State != "known";
        if (rule.Capability == "process_execution")
        {
            string operation = symbol?.Canonical ?? Member(Callee(n));
            bool shell = operation is "child_process.exec" or "child_process.execSync" || operation.EndsWith(".exec", StringComparison.Ordinal) || operation.EndsWith(".execSync", StringComparison.Ordinal);
            if (shell)
            {
                tags.Add("shell-command-text");
                if (captures.TryGetValue("command", out var command))
                {
                    captures["shell_command"] = command;
                    facts["shell_command"] = facts["command"];
                }
            }
            tags.Add(shell ? "process-invocation:shell-command" : "process-invocation:executable-selection");
        }
        if (rule.Capability == "dynamic_code_execution" && facts.TryGetValue("code", out var code) && code.Value is not StringLiteral ||
            rule.Capability == "outbound_network_request" && Dynamic("endpoint") ||
            rule.Capability == "redirect" && Dynamic("location") || rule.Capability == "process_execution" && (Dynamic("command") || operands.TryGetValue("command", out int cmd) && Kind(cmd) == "template_string" && Children(cmd).Any(i => Kind(i) == "template_substitution")))
            tags.AddRange(["review-origin:decision-critical", "review-language:" + Label]);
        if (rule.Capability == "deserialization")
            {
            bool executable = JavaScriptAnalysis.Family(rule.Id) == "node-serialize-deserialization";
            tags.AddRange([executable ? "loader-capability:executable-object" : "loader-capability:structured-data", "deserialization-input:bytes-or-text"]);
            if (operands.ContainsKey("type")) tags.Add("deserialization-type-policy:explicit");
            if (JavaScriptAnalysis.Family(rule.Id) == "yaml-deserialization" && DefaultYamlLoad(n))
                tags.Add("js-yaml:default-schema");
            if (executable && Dynamic("payload")) tags.AddRange(["review-origin:decision-critical", "review-language:" + Label]);
        }
        OperandFact[]? operandFacts = null;
        if (rule.Capability == "database_query")
            operandFacts = DatabaseFacts(n, operands, captures, facts, tags);
        if (JavaScriptAnalysis.Family(rule.Id) == "angular-html-trust-bypass")
        {
            string method = Text(Callee(n));
            tags.Add("browser-interpretation:" + (method.EndsWith("TrustScript") ? "script" : method.EndsWith("TrustResourceUrl") ? "resource-url" : method.EndsWith("TrustUrl") ? "url" : "html-markup"));
            tags.Add("html-boundary:framework-trust-bypass");
            if (Dynamic("content")) tags.AddRange(["review-origin:decision-critical", "review-language:" + Label]);
        }
        if (rule.Capability is "outbound_network_request" or "resource_access")
        {
            int owner = Scope(n);
            var boundaries = rule.Capability == "resource_access" ? SelectorFacts(n, operands) : [];
            if (owner != 0 && Kind(owner) is not ("generator_function" or "generator_function_declaration")) boundaries.Add(new(rule.Capability == "resource_access" ? "resource_operation" : "outbound_operation", "query_structure", Location(owner), "local_callable_context",
                ["caller_authority", "branch_ordering", "operation_effects"]));
            if (boundaries.Count > 0) operandFacts = [.. boundaries];
            if (facts.GetValueOrDefault("endpoint")?.Value is StringLiteral endpoint && endpoint.Value.StartsWith('/') && !endpoint.Value.StartsWith("//"))
                tags.Add("url-shape:root-relative-request-target");
        }
        observations[(rule.Id, n)] = new(EvidenceId.For(path, rule.Id, tree[n].Start, tree[n].End), rule.Id, rule.Kind, rule.Capability,
            Location(n), Enclosing(n), captures.Count == 0 ? null : captures, rule.Cwe.Length == 0 ? null : rule.Cwe, [.. tags], rule.Confidence,
            new("ast", normalized ? "ast-grep 0.45.1 + symbol-normalizer" : "ast-grep 0.45.1", rule.Version),
            new(false, Reach(n), new("always"), facts.Count == 0 ? null : facts, runtime, operandFacts), symbol);
    }
}
