using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string DirectorySearcher = "System.DirectoryServices.DirectorySearcher", DirectoryEntry = "System.DirectoryServices.DirectoryEntry",
        SearchRequest = "System.DirectoryServices.Protocols.SearchRequest", XmlDocument = "System.Xml.XmlDocument", EncoderType = "Microsoft.Security.Application.Encoder";
    private const string SearchFilter = "csharp-directory-searcher-filter", DirectoryPath = "csharp-directory-entry-path", RequestFilter = "csharp-ldap-search-request-filter",
        RequestDn = "csharp-ldap-search-request-dn", XPath = "csharp-xpath-expression", FilterEncoder = "csharp-antixss-ldap-filter-encoding",
        DnEncoder = "csharp-antixss-ldap-dn-encoding", AppliedFilter = "csharp-antixss-filter-applied-to-ldap-filter", AppliedDn = "csharp-antixss-dn-applied-to-ldap-dn";
    private const string DirectoryEngine = "mehscan csharp-injection-summary 1";
    public static readonly string[] DirectoryRuleIds = [SearchFilter, DirectoryPath, RequestFilter, RequestDn, SearchFilter + "-assignment",
        DirectoryPath + "-assignment", XPath, FilterEncoder, DnEncoder, AppliedFilter, AppliedDn];
    private static readonly Lazy<PatternSet<RulePattern>> LdapPatterns = new(() => RuleCatalog.CompileCsharp(CsharpPatternPass.Directory, includeSymbols: true));

    private static (string Rule, string Capability, string Tag)? LdapEncoder(string method) => method switch
    {
        "LdapFilterEncode" => (FilterEncoder, "ldap_filter_encoding", "filter"),
        "LdapDistinguishedNameEncode" => (DnEncoder, "ldap_distinguished_name_encoding", "distinguished-name"),
        _ => null
    };

    public void CollectDirectoryQueries(ImportScope project)
    {
        if (tree.Source.IndexOf("DirectoryServices"u8) < 0 && tree.Source.IndexOf("XPath"u8) < 0 && tree.Source.IndexOf("Xml"u8) < 0 &&
            tree.Source.IndexOf("Ldap"u8) < 0) return;
        List<(int Site, int Operand, string Rule, string Role)> queries = [];
        foreach (int node in creations)
        {
            string type = Text(tree.Field(node, "type"));
            bool search = TypeIs(type, DirectorySearcher), entry = TypeIs(type, DirectoryEntry);
            if (!search && !entry && !TypeIs(type, SearchRequest)) continue;
            int[] args = [.. Named(tree.Field(node, "arguments"))];
            if (!entry && !search)
            {
                if (args.Length >= 2 && !DirectoryReceiver(node, args[1], XmlDocument))
                {
                    queries.Add((node, args[1], RequestFilter, "filter"));
                    queries.Add((node, args[0], RequestDn, "distinguished_name"));
                }
                continue;
            }
            int value = -1;
            for (int n = node + 1; n < tree[node].Next; n++)
                if (Kind(n) == "assignment_expression")
                {
                    string left = Compact(Text(tree.Field(n, "left")));
                    if (left.StartsWith("this.", StringComparison.Ordinal)) left = left[5..];
                    if (left == (search ? "Filter" : "Path")) { value = tree.Field(n, "right"); break; }
                }
            if (value < 0 && args.Length > 0)
                value = search && DirectoryReceiver(node, args[0], DirectoryEntry) ? (args.Length > 1 ? args[1] : -1) : args[0];
            if (value >= 0) queries.Add((node, value, search ? SearchFilter : DirectoryPath, search ? "filter" : "distinguished_name"));
        }
        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            if (Kind(fn) != "member_access_expression" || Name(fn) is not ("Compile" or "Evaluate" or "Select" or "SelectSingleNode" or "SelectNodes" or "Matches")) continue;
            int receiver = tree.Field(fn, "expression");
            if (!TypeIs(Text(receiver), "System.Xml.XPath.XPathExpression") && !(Identifier(Compact(Text(receiver))) &&
                (DirectoryReceiver(call, receiver, "System.Xml.XPath.XPathNavigator") || DirectoryReceiver(call, receiver, "System.Xml.XmlNode") ||
                 DirectoryReceiver(call, receiver, XmlDocument)))) continue;
            if (Named(tree.Field(call, "arguments")).FirstOrDefault(-1) is int value && value >= 0) queries.Add((call, value, XPath, "expression"));
        }
        for (int n = 0; n < tree.Count; n++)
        {
            if (Kind(n) != "assignment_expression") continue;
            int left = tree.Field(n, "left"), value = tree.Field(n, "right");
            if (Kind(left) != "member_access_expression" || value < 0) continue;
            string name = Name(left);
            int receiver = tree.Field(left, "expression");
            if (name is not ("Filter" or "Path") || !Identifier(Compact(Text(receiver))) || !DirectoryReceiver(n, receiver, name == "Filter" ? DirectorySearcher : DirectoryEntry)) continue;
            queries.Add((n, value, name == "Filter" ? SearchFilter + "-assignment" : DirectoryPath + "-assignment", name == "Filter" ? "filter" : "distinguished_name"));
        }
        if (tree.Source.IndexOf("Ldap"u8) >= 0) CollectLdapEncoders(project, queries);
        foreach (var (site, value, rule, role) in queries)
        {
            List<string> tags = rule == XPath ? ["xpath", "query", "injection"] : ["ldap", role == "filter" ? "filter" : "dn"];
            var literal = Literal(value);
            string text = Text(value).Trim();
            if (rule != XPath && DynamicOperand(text, literal)) tags.Add("review-origin:decision-critical");
            else if (ReviewLanguageOperand(text, literal)) tags.AddRange(["review-origin:decision-critical", "review-language:csharp"]);
            AddObservation(site, value, rule, "sink", rule == XPath ? "xpath_query" : "ldap_query", role,
                rule == XPath ? ["CWE-643"] : ["CWE-90"], [.. tags], DirectoryEngine, "medium");
        }
    }

    private bool DirectoryReceiver(int site, int receiver, string canonical)
    {
        if (Kind(receiver) == "object_creation_expression") return TypeIs(Text(tree.Field(receiver, "type")), canonical);
        string name = Text(receiver).Trim();
        if (!Identifier(name)) return false;
        int scope = FlowScope(site);
        foreach (int decl in ReceiverDeclarations(name))
        {
            if (decl >= site) break;
            if (decl < scope) continue;
            int type = tree.Field(Kind(decl) == "parameter" ? decl : tree[decl].Parent, "type");
            if (TypeIs(Text(type), canonical)) return true;
            if (Kind(decl) == "variable_declarator")
                for (int c = decl + 1; c < tree[decl].Next; c++)
                    if (Kind(c) == "object_creation_expression" && TypeIs(Text(tree.Field(c, "type")), canonical)) return true;
        }
        return false;
    }

    private void CollectLdapEncoders(ImportScope project, List<(int Site, int Operand, string Rule, string Role)> queries)
    {
        var raw = new Dictionary<int, int>();
        foreach (var hit in Scanner.Matches(tree, source, LdapPatterns.Value, true, null))
            if (hit.Matcher.CaptureFirstNode(hit.Rule.Captures["value"]) is int value) raw.TryAdd(hit.Node, value);
        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            string method = Kind(fn) == "member_access_expression" ? Name(fn) : Text(fn);
            if (LdapEncoder(method) is not {} encoder) continue;
            string observed = Text(fn).Trim();
            var symbol = OwnedSymbol(project, call, observed, EncoderType + "." + method);
            // An alias names a type even when an object initializer assigns a property with the same spelling.
            if (symbol == null && apiBindings!.Imports.Resolve(observed, EncoderType + "." + method, false) is { Method: "alias" } imported)
            {
                string head = observed.Split('.', 2)[0];
                if (!Parameters(FlowScope(call)).Any(p => Name(p) == head)) symbol = imported;
            }
            bool pattern = raw.TryGetValue(call, out int value);
            if (!pattern) value = Named(tree.Field(call, "arguments")).FirstOrDefault(-1);
            if (value < 0 || symbol == null && (!pattern || ShadowsApi(observed.Split('.', 2)[0], call))) continue;
            var item = AddObservation(call, value, encoder.Rule, "sanitizer", encoder.Capability, "value", ["CWE-90"],
                ["ldap", encoder.Tag, "encoding", "antixss", "dotnet"],
                pattern ? "ast-grep 0.45.1" : "ast-grep 0.45.1 + symbol-normalizer", "medium");
            if (symbol != null) Evidence[^1] = item = item with { SymbolResolution = symbol };
            if (Usable(item)) encoders.Add((call, value, item));
        }
        var seen = new HashSet<(int, string)>();
        foreach (var (_, operand, rule, role) in queries)
        {
            if (rule == XPath) continue;
            var protections = RuleCatalog.LdapValueProtections.Value[role];
            if (!protections.Any()) continue;
            for (int n = operand; n < tree[operand].Next; n++)
            {
                if (Kind(n) != "invocation_expression") continue;
                int fn = tree.Field(n, "function");
                if (Kind(fn) != "member_access_expression" || LdapEncoder(Name(fn)) is not {} encoder ||
                    !protections.Any(binding => binding.Capability == encoder.Capability) ||
                    !TypeIs(Text(tree.Field(fn, "expression")), EncoderType)) continue;
                int val = Named(tree.Field(n, "arguments")).FirstOrDefault(-1);
                if (val < 0) continue;
                if (!seen.Add((n, role))) break;
                var item = AddObservation(n, operand, role == "filter" ? AppliedFilter : AppliedDn, "validation",
                    encoder.Capability, role, ["CWE-90"], ["ldap", "encoding", "exact-context"], DirectoryEngine, "medium");
                AddLiteralCapture(item, "value", val);
                if (Usable(item)) encoders.Add((n, val, item));
                break;
            }
        }
        encoders.Sort((a, b) => a.Site == b.Site ? string.CompareOrdinal(a.Evidence.RuleId, b.Evidence.RuleId) : a.Site.CompareTo(b.Site));
    }
}
