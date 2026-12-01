namespace Mehscan;

internal sealed partial class PythonDocument
{
    private const string PathContainment = "python-path-containment-check";
    private const string UploadBasename = "python-uploaded-filename-validation";
    private const string ArgumentSeparation = "python-process-argument-separation";
    private const string DynamicRestriction = "python-dynamic-code-restriction";
    private const string UrlDestination = "python-url-destination-validation";
    private readonly List<GuardProof> operandGuards = [];
    private sealed record GuardProof(PythonEvidence Evidence, int Operand, int Scope, int Start, int End);

    internal static bool SupportsControls(string id) => id is PathContainment or UploadBasename or ArgumentSeparation or DynamicRestriction or UrlDestination or
        "python-login-required-authentication" or "python-permission-required-authorization";

    private void AddBranchControls(IReadOnlyDictionary<string, RuleDefinition> definitions, List<PythonEvidence> evidence)
    {
        bool paths = source.Bytes.AsSpan().IndexOf("commonpath"u8) >= 0 || source.Bytes.AsSpan().IndexOf("basename"u8) >= 0;
        bool redirects = source.Bytes.AsSpan().IndexOf("url_has_allowed_host_and_scheme"u8) >= 0;
        bool urls = source.Bytes.AsSpan().IndexOf("urlparse"u8) >= 0 || source.Bytes.AsSpan().IndexOf("urlsplit"u8) >= 0;
        if (!paths && !redirects && !urls) return;
        for (int statement = 1; statement < tree.Count; statement++)
        {
            if (Kind(statement) != "if_statement" || !Valid(statement)) continue;
            int condition = UnwrapSql(Field(statement, "condition"));
            int tested = condition;
            bool negated = false;
            if (Kind(tested) == "not_operator")
            {
                tested = UnwrapSql(Children(tested).FirstOrDefault(-1));
                negated = true;
            }
            if (urls) AddParsedUrlObservations(statement, tested, negated, definitions[UrlDestination], evidence);
            if (redirects && RedirectControl(tested) is {} redirect)
            {
                if (redirect.Proved)
                {
                    var definition = definitions[RedirectValidation];
                    var guard = Observe(definition, tested, Locate(tested), redirect.Operands, definition.Tags, null, null);
                    AddGuard(statement, guard, redirect.Operands["location"], negated);
                }
                // The ordinary catalog pass emits the validation call.
                continue;
            }
            if (!paths || Kind(tested) != "comparison_operator" || Children(tested).ToArray() is not [var left, var right]) continue;
            string? comparison = tree.Children(tested).Where(node => !tree[node].Named).Select(Kind).FirstOrDefault();
            if (comparison is not ("==" or "!=")) continue;
            var comparisonControl = PathComparison(left, right) ?? PathComparison(right, left);
            if (comparisonControl is not {} proof) continue;
            var rule = definitions[proof.Rule];
            var observed = Observe(rule, tested, Locate(tested), proof.Operands, rule.Tags, null, null);
            evidence.Add(observed);
            if (proof.Proved)
                AddGuard(statement, observed, proof.Operands["path"], negated ^ (comparison == "!="));
        }
    }

    private (Dictionary<string, int> Operands, bool Proved)? RedirectControl(int call)
    {
        if (Kind(call) != "call" || Resolve(Field(call, "function"), bindingModules)?.Canonical !=
            "django.utils.http.url_has_allowed_host_and_scheme") return null;
        var args = Args(call);
        int destination = args.Operand(0, "url"), hosts = args.Operand(1, "allowed_hosts");
        if (destination < 0 || hosts < 0) return null;
        var operands = new Dictionary<string, int> { ["location"] = destination, ["allowlist"] = hosts };
        if (args.Operand(2, "require_https") is >= 0 and var https) operands.Add("require_https", https);
        bool fixedHostPolicy = LiteralStrings(hosts) is { Length: > 0 } allowed &&
            allowed.All(host => host.Length > 0 && !host.Contains('*') && !host.Contains('/'));
        return (operands, fixedHostPolicy);
    }

    private (string Rule, Dictionary<string, int> Operands, bool Proved)? PathComparison(int call, int expected)
    {
        if (Kind(call) != "call") return null;
        string? symbol = Resolve(Field(call, "function"), bindingModules)?.Canonical;
        int operand = Args(call).Operand(0, symbol == "os.path.commonpath" ? "paths" : "path");
        if (symbol == "os.path.basename" && SameValue(operand, expected))
            return (UploadBasename, new() { ["value"] = expected }, false);
        if (symbol != "os.path.commonpath" || Kind(operand) is not ("list" or "tuple") ||
            Children(operand).ToArray() is not [var first, var second]) return null;
        if (!SameValue(first, expected)) (first, second) = (second, first);
        if (!SameValue(first, expected) || SameValue(first, second)) return null;
        var operands = new Dictionary<string, int> { ["base"] = first, ["path"] = second };
        return (PathContainment, operands, ResolvedPath(first) && ResolvedPath(second));
    }

    private bool ResolvedPath(int input)
    {
        int node = StableValue(input);
        return Kind(node) == "call" && Resolve(Field(node, "function"), bindingModules)?.Canonical == "os.path.realpath";
    }

    private bool SameValue(int left, int right)
    {
        if (left < 0 || right < 0) return false;
        left = StableValue(left);
        right = StableValue(right);
        if (left == right) return true;
        if (String(left) is {} literal && String(right) == literal) return true;
        return Kind(left) == "identifier" && Kind(right) == "identifier" && scopes[left] == scopes[right] &&
            Text(left) == Text(right) && flowParameters.ContainsKey((scopes[left], Text(left)));
    }

    private void AddGuard(int statement, PythonEvidence evidence, int operand, bool reject)
    {
        int branch = Field(statement, "consequence");
        if (branch < 0) return;
        if (!reject)
        {
            operandGuards.Add(new(evidence, operand, scopes[statement], tree[branch].Start, tree[branch].End));
            return;
        }
        int block = tree[statement].Parent;
        if (Field(statement, "alternative") >= 0 || Kind(block) != "block" ||
            Children(branch).ToArray() is not [var exit] || Kind(exit) is not ("return_statement" or "raise_statement")) return;
        operandGuards.Add(new(evidence, operand, scopes[statement], tree[statement].End, tree[block].End));
    }

    private PythonEvidence? GuardFor(PythonEvidence sink, int operand, string? capability)
    {
        if (capability is not ("path_containment_check" or "redirect_destination_validation")) return null;
        return GuardAt(sink.Location, operand, capability);
    }

    private PythonEvidence? GuardAt(Location sink, int operand, string capability)
    {
        foreach (var proof in operandGuards)
            if (proof.Evidence.Capability == capability && proof.Scope == scopes[operand] && proof.Start <= sink.Start.ByteOffset &&
                proof.End >= sink.End.ByteOffset && SameValue(proof.Operand, operand)) return proof.Evidence;
        return null;
    }

    private OperandFact? OutboundValidation(Location at, int endpoint, string canonical, PythonArguments args)
    {
        if (GuardAt(at, endpoint, "url_destination_validation") is not {} guard) return null;
        bool disablesRedirects = FixedRedirectPolicy(canonical, args);
        return new("endpoint", "semantic_definition", guard.Location, "HTTPS scheme and literal hostname allowlist",
            disablesRedirects ? ["client_url_parsing", "dns_and_address_resolution"] : ["client_url_parsing", "dns_and_address_resolution", "redirect_targets"]);
    }

    private sealed record UrlTest(int Site, int Parsed, int Endpoint, int Match, bool Host);

    private void AddParsedUrlObservations(int statement, int condition, bool reject, RuleDefinition rule, List<PythonEvidence> output)
    {
        var tests = UrlTests(condition, 5).Take(8).ToArray();
        var covered = new HashSet<int>();
        foreach (var host in tests.Where(test => test.Host))
        {
            var https = tests.FirstOrDefault(test => !test.Host && test.Parsed == host.Parsed);
            if (https == null || LiteralStrings(host.Match) is not { Length: > 0 } allowlist ||
                allowlist.Any(name => name.Length == 0 || name.Contains('*') || name.Contains('/'))) continue;
            var controls = new Dictionary<string, int> { ["endpoint"] = host.Endpoint, ["allowlist"] = host.Match, ["scheme"] = https.Match };
            var guard = Observe(rule, condition, Locate(condition), controls, rule.Tags, null, null);
            output.Add(guard);
            covered.UnionWith([host.Site, https.Site]);
            AddGuard(statement, guard, host.Endpoint, reject);
            break;
        }
        foreach (var test in tests.Where(test => !covered.Contains(test.Site)))
            output.Add(Observe(rule, test.Site, Locate(test.Site), new()
            {
                ["endpoint"] = test.Endpoint, [test.Host ? "allowlist" : "scheme"] = test.Match
            }, rule.Tags, null, null));
    }

    private IEnumerable<UrlTest> UrlTests(int node, int depth)
    {
        if (depth == 0) yield break;
        node = UnwrapSql(node);
        if (Kind(node) == "boolean_operator" && Name(node, "operator") == "and")
        {
            foreach (var left in UrlTests(Field(node, "left"), depth - 1)) yield return left;
            foreach (var right in UrlTests(Field(node, "right"), depth - 1)) yield return right;
            yield break;
        }
        if (Kind(node) != "comparison_operator" || Children(node).ToArray() is not [var member, var match]) yield break;
        string? operation = tree.Children(node).Where(child => !tree[child].Named).Select(Kind).FirstOrDefault();
        if (operation == "==" && String(StableValue(member)) == "https") (member, match) = (match, member);
        if (Kind(member) != "attribute" || MemberWritten(member)) yield break;
        string property = Name(member, "attribute");
        bool host = property == "hostname" && operation == "in";
        if (!host && (property != "scheme" || operation != "==" || String(StableValue(match)) != "https")) yield break;
        int parsed = StableValue(Field(member, "object"));
        if (Kind(parsed) != "call" || Resolve(Field(parsed, "function"), bindingModules)?.Canonical is not
            ("urllib.parse.urlparse" or "urllib.parse.urlsplit")) yield break;
        if (Args(parsed).Operand(0, "url") is >= 0 and var endpoint)
            yield return new(node, parsed, endpoint, match, host);
    }

    private bool FixedRedirectPolicy(string canonical, PythonArguments args)
    {
        if (args.OpaqueKeywords || !args.FixedPositionalCount) return false;
        if (canonical.StartsWith("requests.", StringComparison.Ordinal)) return Kind(StableValue(args.Keyword("allow_redirects"))) == "false";
        return canonical.StartsWith("httpx.", StringComparison.Ordinal) &&
            (Kind(StableValue(args.Keyword("follow_redirects"))) == "false" ||
             !args.HasKeyword("follow_redirects") && canonical.AsSpan("httpx.".Length).IndexOf('.') < 0);
    }

    private (int Value, ResolvedSymbol Symbol)? HtmlEncoder(int node)
    {
        if (Kind(node) != "call" || Resolve(Field(node, "function"), bindingModules) is not {} binding || !Valid(node)) return null;
        var args = Args(node);
        int value = binding.Canonical switch
        {
            "html.escape" or "markupsafe.escape" or "django.utils.html.escape" or "django.utils.html.conditional_escape" => args.Operand(0, null),
            "django.utils.html.format_html" when args.PositionalCount == 2 && args.FixedPositionalCount && !args.OpaqueKeywords &&
                String(args.Operand(0, "format_string")) is ("{}" or "{0}") => args.Operand(1, null),
            _ => -1
        };
        return value < 0 ? null : (value, binding);
    }
}
