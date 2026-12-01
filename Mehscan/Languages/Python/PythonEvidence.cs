using AstGrep;

namespace Mehscan;

internal sealed record PythonEvidence(string Id, string RuleId, string Kind, string Capability, Location Location,
    string? EnclosingSymbol, Dictionary<string, SourceMatch>? Captures, string[]? CweCandidates, string[] Tags,
    string Confidence, EvidenceProvenance Provenance, PythonEvidenceContext Context, ResolvedSymbol? SymbolResolution) : EvidenceItem;

internal sealed record PythonEvidenceContext(bool Comment, Reachability Reachability, Availability Availability,
    Dictionary<string, LiteralFact>? Literals = null, OperandFact[]? OperandFacts = null, PythonHttpRoute[]? HttpRoutes = null,
    ResourcePolicy? ResourcePolicy = null);

internal sealed partial class PythonDocument(SourceText source, SyntaxTree tree)
{
    private static readonly Reachability UnknownReachability = new("unknown");
    private static readonly Availability UnknownAvailability = new("unknown");
    private static readonly LiteralFact UnknownLiteral = new("unknown");
    private IReadOnlySet<string> bindingModules = null!;

    internal (List<PythonEvidence> Evidence, List<DirectPath> Paths) Collect(
        ILookup<string, (RuleDefinition Rule, RuleSymbol Symbol)> catalog, RuleDefinition request,
        RuleDefinition route, IReadOnlyDictionary<string, RuleDefinition> definitions, PythonProject project, bool reviewQuestions)
    {
        if (reviewQuestions) mutations = new();
        var localModules = project.LocalModules;
        bindingModules = localModules;
        var ingress = RequestReads(request, localModules);
        AddUploadInputs(definitions, ingress);
        requestInputs = ingress;
        List<PythonEvidence> evidence = [.. ingress.Values];
        List<DirectPath> paths = [];
        AddBranchControls(definitions, evidence);
        foreach (int call in calls)
        {
            int function = Field(call, "function");
            var symbol = Resolve(function, localModules);
            AddPrimitiveBoundary(call, function, symbol, Emit);
            if (symbol == null) continue;
            AddIdentityPolicy(call, symbol, evidence);
            AddTemplateOutput(call, symbol, project.Templates, evidence, ingress, paths);
            if (mutations != null) AddFilesystemMutation(call, symbol.Canonical, localModules);
            if (!catalog.Contains(symbol.Canonical) || !Valid(call)) continue;
            var location = Locate(call);

            var args = new PythonArguments(this, Field(call, "arguments"));
            foreach (var (rule, definition) in catalog[symbol.Canonical])
            {
                if (!args.MatchesRequirements(rule.Tags)) continue;
                var operands = Operands(args, definition);
                if (operands == null) continue;
                string[] tags = rule.Tags;
                var facts = ProcessFacts(symbol.Canonical, args, operands, ref tags);
                if (rule.Capability == "outbound_network_request" && operands.TryGetValue("endpoint", out int endpoint) &&
                    OutboundValidation(location, endpoint, symbol.Canonical, args) is {} validation)
                    facts = [.. facts ?? [], validation];
                if (!AddCatalogOperands(rule.Id, args, operands)) continue;
                Record(rule, call, location, operands, tags, facts, symbol);
            }
        }
        AddRoutes(route, evidence);
        AddResolvedHandlers(evidence);
        AddFlaskHtmlReturns(Emit);
        AddFrameworkRuntimePolicy(project, evidence);
        AddDecoratorEvidence(definitions, evidence);
        AddPolicyFlags(definitions, evidence);
        AddFlaskSessionReads(ingress, evidence);
        AddSourceContentWrites(evidence, ingress, paths);
        AddCredentialLogging(ingress, evidence);
        AddSql(definitions, project, evidence, ingress, paths);
        AddSessionWrites(localModules);
        AddDjangoQueries(project, definitions, evidence, ingress, paths);
        AddDjangoWrites(project, evidence, ingress, paths);
        AddAlchemyResources(project, evidence, ingress, paths);
        AddNoSql(project, definitions, evidence, ingress, paths);
        linkedPaths = paths;
        evidence.Sort(static (left, right) => left.Location.Start.ByteOffset != right.Location.Start.ByteOffset
            ? left.Location.Start.ByteOffset.CompareTo(right.Location.Start.ByteOffset)
            : string.CompareOrdinal(left.RuleId, right.RuleId));
        return (evidence, paths);

        void Emit(string id, int site, Dictionary<string, int> operands, ResolvedSymbol? symbol)
        {
            if (!Valid(site)) return;
            var rule = definitions[id];
            Record(rule, site, Locate(site), operands, rule.Tags, null, symbol);
        }

        void Record(RuleDefinition rule, int site, Location at, Dictionary<string, int> operands, string[] tags, OperandFact[]? facts, ResolvedSymbol? symbol)
        {
            var observation = Observe(rule, site, at, operands, tags, facts, symbol);
            evidence.Add(observation);
            if (rule.Kind != "sink") return;
            bool composition = rule.Capability is "dynamic_code_execution" or "process_execution" or "html_output" or "redirect" or
                "outbound_network_request" or "filesystem_read" or "filesystem_write" or "deserialization" or "xml_parsing" or "template_evaluation";
            AddForwardedSink(site, observation, operands, composition);
            if (ingress.Count != 0) LinkDirectInputs(observation, operands, ingress, paths, composition);
        }
    }

    private PythonEvidence Observe(RuleDefinition rule, int node, Location location, Dictionary<string, int> operands,
        string[] tags, OperandFact[]? facts, ResolvedSymbol? symbol)
    {
        if (rule.Kind == "sink" && EnclosingFunction(node) is >= 0 and var callable)
        {
            string? role = rule.Capability switch
            {
                "database_query" => "query_operation",
                "outbound_network_request" => "outbound_operation",
                "filesystem_read" or "filesystem_write" or "resource_access" => "resource_operation",
                _ => null
            };
            if (role != null) facts = [.. facts ?? [], new(role, "query_structure", Locate(callable), "local_callable_context", [])];
        }
        var captures = operands.ToDictionary(pair => pair.Key, pair => Capture(pair.Value), StringComparer.Ordinal);
        var literals = operands.ToDictionary(pair => pair.Key, pair => Literal(StableValue(pair.Value)), StringComparer.Ordinal);
        int owner = EnclosingFunction(node);
        var evidence = new PythonEvidence(EvidenceId.For(location.Path, rule.Id, location.Start.ByteOffset, location.End.ByteOffset),
            rule.Id, rule.Kind, rule.Capability, location, owner >= 0 ? Name(owner, "name") : null, captures, rule.Cwe, tags, rule.Confidence,
            new("ast", "mehscan Python API binding 1", rule.Version),
            new(false, UnknownReachability, UnknownAvailability, literals, facts), symbol);
        return WithRouteContext(evidence, owner);
    }

    private int EnclosingFunction(int node)
    {
        for (int scope = scopes[node]; scope != 0; scope = scopes[scope])
            if (Kind(scope) == "function_definition") return scope;
        return -1;
    }

    private Dictionary<string, int>? Operands(PythonArguments args, RuleSymbol definition)
    {
        Dictionary<string, int> result = new(StringComparer.Ordinal);
        foreach (var (role, position) in definition.Captures)
        {
            int operand = args.Operand(position, Keyword(definition.Canonical, role, position));
            if (operand < 0)
            {
                if (role == "arguments" && definition.Canonical == "asyncio.create_subprocess_exec") continue;
                return null;
            }
            result.Add(role, operand);
        }
        if (definition.Canonical == "shutil.move" && result.TryGetValue("source", out int source))
            result["filesystem_source"] = source;
        return result;
    }

    private static string? Keyword(string canonical, string role, int position) => role switch
    {
        "endpoint" => "url",
        "method" when canonical is "requests.request" or "httpx.request" => "method",
        "command" when Subprocess(canonical) => "args",
        "payload" when canonical == "numpy.load" => "file",
        "payload" when canonical is "torch.load" => "f",
        "source" when canonical.StartsWith("shutil.", StringComparison.Ordinal) => "src",
        "destination" when canonical.StartsWith("shutil.", StringComparison.Ordinal) => "dst",
        "path" when canonical.StartsWith("shutil.", StringComparison.Ordinal) => position == 0 ? "src" : "dst",
        "path" when canonical is "os.remove" or "os.unlink" => "path",
        "location" when canonical is "flask.redirect" or "flask.helpers.redirect" => "location",
        "location" when canonical == "django.shortcuts.redirect" => "to",
        "location" when canonical.StartsWith("django.http.", StringComparison.Ordinal) => "redirect_to",
        "location" => "url",
        "value" when canonical.StartsWith("os.path.", StringComparison.Ordinal) => "path",
        "value" when canonical.StartsWith("urllib.parse.", StringComparison.Ordinal) => "url",
        _ => null
    };

    private static bool Subprocess(string canonical) => canonical is "subprocess.Popen" or "subprocess.run" or
        "subprocess.call" or "subprocess.check_call" or "subprocess.check_output";

    private OperandFact[]? ProcessFacts(string canonical, PythonArguments args, Dictionary<string, int> operands, ref string[] tags)
    {
        bool alwaysShell = canonical is "os.system" or "os.popen" or "subprocess.getoutput" or
            "subprocess.getstatusoutput" or "asyncio.create_subprocess_shell";
        if (alwaysShell)
        {
            tags = [.. tags, "shell-command-text"];
            if (operands.TryGetValue("command", out int command)) operands["shell_command"] = command;
            return null;
        }
        if (!Subprocess(canonical) || args.Keyword("shell") is not (>= 0 and var shell)) return null;

        operands["shell_mode"] = shell;
        string value = Kind(shell) switch { "true" => "true", "false" => "false", _ => "unresolved" };
        if (value == "true")
        {
            tags = [.. tags, "shell-command-text"];
            if (operands.TryGetValue("command", out int command)) operands["shell_command"] = command;
        }
        else if (value == "unresolved") tags = [.. tags, "review-origin:decision-critical"];
        return [new("process_options", "process_shell_mode", Locate(shell), value,
            ["callable_contract", "argument_semantics", "platform_and_execution"])];
    }

    private LiteralFact Literal(int node)
    {
        if (Kind(node) == "true") return new("known", new BooleanLiteral(true));
        if (Kind(node) == "false") return new("known", new BooleanLiteral(false));
        if (Kind(node) == "none") return new("known", new NullLiteral());
        if (Kind(node) == "identifier") return new("unknown", References: [Text(node)]);
        if (Kind(node) != "string") return UnknownLiteral;
        string text = Text(node);
        if (text.Length < 2 || text[0] is not ('"' or '\'') || text[^1] != text[0]) return UnknownLiteral;
        int quoteWidth = text.Length >= 6 && text[0] == text[1] && text[0] == text[2] ? 3 : 1;
        ReadOnlySpan<char> value = text.AsSpan(quoteWidth, text.Length - quoteWidth * 2);
        return value.Contains('\\') ? UnknownLiteral : new("known", new StringLiteral(value.ToString()));
    }
}
