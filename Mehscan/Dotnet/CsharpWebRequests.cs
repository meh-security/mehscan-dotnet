using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string WebRequestFactory = "csharp-outbound-http", LegacyDispatch = "csharp-webrequest-dispatch";
    private static readonly Lazy<PatternSet<RulePattern>> WebRequestPatterns = new(() => RuleCatalog.Compile([Language.Csharp],
        name => name.Replace('\\', '/') == "rules/cwe-918/outbound-request.yml", id => id == WebRequestFactory, includeSymbols: true)[Language.Csharp]);

    public void CollectWebRequests(ImportScope project)
    {
        if (tree.Source.IndexOf("Create"u8) < 0 && tree.Source.IndexOf("GetResponse"u8) < 0 && tree.Source.IndexOf("GetRequestStream"u8) < 0) return;
        Dictionary<int, int> raw = [];
        foreach (var hit in Scanner.Matches(tree, source, WebRequestPatterns.Value, true, null))
            if (hit.Matcher.CaptureFirstNode(hit.Rule.Captures["endpoint"]) is int value) raw.TryAdd(hit.Node, value);
        Dictionary<int, (DotnetEvidence Item, int Endpoint)> producers = [];
        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            string method = Kind(fn) == "member_access_expression" ? Name(fn) : Text(fn);
            if (method is not ("Create" or "CreateHttp" or "CreateDefault")) continue;
            string observed = Text(fn).Trim();
            bool matched = raw.TryGetValue(call, out int endpoint);
            var symbol = OwnedSymbol(project, call, observed, "System.Net.WebRequest." + method);
            if (symbol == null && (!matched || ShadowsApi(observed.Split('.', 2)[0], call))) continue;
            if (!matched) endpoint = Named(tree.Field(call, "arguments")).FirstOrDefault(-1);
            if (endpoint < 0) continue;
            var item = AddObservation(call, endpoint, WebRequestFactory, "resource", "outbound_network_request", "endpoint", ["CWE-918"],
                ["http", "network", "ssrf", "outbound-request:construction-context"], matched ? "ast-grep 0.45.1" : "ast-grep 0.45.1 + symbol-normalizer", version: 2);
            if (symbol != null) Evidence[^1] = item = item with { SymbolResolution = symbol };
            producers.Add(call, (item, endpoint));
        }
        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function"), receiver = tree.Field(fn, "expression");
            string method = Name(fn);
            if (receiver < 0 || !WebRequestSend(method)) continue;
            int arity = Named(tree.Field(call, "arguments")).Count();
            if (arity != (method.StartsWith("Begin", StringComparison.Ordinal) ? 2 : 0)) continue;
            var origin = Origin(receiver, 8);
            if (origin == null && !IsLegacyRequest(receiver)) continue;
            List<string> tags = ["http", "network", "legacy-webrequest", "outbound-request:dispatch", "outbound-request:dispatch"];
            string[]? related = null;
            int endpoint = -1, parsedEndpoint = -1;
            if (origin is {} binding)
            {
                var producer = producers[binding.Producer];
                related = [producer.Item.Id];
                if (binding.Decl < 0 || Unchanged(binding.Decl, binding.Use, call)) endpoint = producer.Endpoint;
                else tags.Add("request-authority-after-hook-unresolved");
            }
            if (endpoint < 0) tags.Add("outbound-request:unresolved-producer");
            else if (Evidence.FirstOrDefault(e => e.RuleId == "csharp-url-parsing" && e.Location.Start.ByteOffset == tree[endpoint].Start &&
                e.Location.End.ByteOffset == tree[endpoint].End)?.Captures?.GetValueOrDefault("value") is {} parsed)
            {
                parsedEndpoint = endpoint;
                for (int n = endpoint; n < tree[endpoint].Next; n++)
                    if (tree[n].Start == parsed.Location.Start.ByteOffset && tree[n].End == parsed.Location.End.ByteOffset) { endpoint = n; break; }
            }
            // A request object without an established destination has no endpoint to follow.
            string engine = CallEngine + " outbound-dispatch-accounting 1";
            if (endpoint < 0)
            {
                int owner = EnclosingMethod(call);
                Evidence.Add(new(EvidenceId.For(file.Relative, LegacyDispatch, tree[call].Start, tree[call].End), LegacyDispatch, "sink", "outbound_network_request",
                    source.Locate(tree[call].Start, tree[call].End), owner < 0 ? null : Name(owner), new() { ["request"] = Capture(receiver) },
                    ["CWE-918"], [.. tags], "medium", new("ast", engine, 1), new(false, Reach(call), (regions ??= new(source.Bytes)).At(tree[call].Start, tree[call].End)), related));
            }
            else
            {
                var item = AddObservation(call, endpoint, LegacyDispatch, "sink", "outbound_network_request", "endpoint", ["CWE-918"],
                    HttpTags(tags, endpoint, Literal(endpoint)), engine, "medium", related);
                item.Captures!.Add("request", Capture(receiver));
                if (parsedEndpoint >= 0) item.Captures.Add("parsed_endpoint", Capture(parsedEndpoint));
            }
        }

        (int Producer, int Decl, int Use)? Origin(int value, int depth)
        {
            if (depth == 0 || value < 0) return null;
            if (Kind(value) is "parenthesized_expression" or "cast_expression")
                return Origin(Named(value).LastOrDefault(n => n != tree.Field(value, "type"), -1), depth - 1);
            if (producers.ContainsKey(value)) return (value, -1, -1);
            if (Kind(value) == "invocation_expression")
            {
                int fn = tree.Field(value, "function");
                if (Name(fn) is "build" or "unwrap" or "expect" or "try_clone" or "uri" or "header" or "headers" or "query" or "body" or "json" or
                    "form" or "timeout" or "basic_auth" or "bearer_auth" or "version") return Origin(tree.Field(fn, "expression"), depth - 1);
            }
            if (Kind(value) != "identifier") return null;
            int decl = Binding(value);
            if (decl < 0) return null;
            int init = Initializer(decl);
            if (Origin(init, depth - 1) is not {} prior) return null;
            return Kind(init) == "identifier" ? (prior.Producer, Binding(init), init) : (prior.Producer, decl, value);
        }

        int Binding(int value) => ReceiverDeclarations(Text(value)).LastOrDefault(n => Kind(n) == "variable_declarator" &&
            tree[n].End <= tree[value].Start && RequestScope(n) == RequestScope(value) && DatabaseLocalVisible(n, value) && Initializer(n) >= 0, -1);

        int RequestScope(int site) => tree.Ancestors(site).FirstOrDefault(n => Kind(n) is "method_declaration" or "lambda_expression", -1);
        bool Unchanged(int decl, int site, int consumer)
        {
            string name = Text(site);
            if (!DatabaseIndex().Identifiers.TryGetValue(name, out var uses)) return true;
            foreach (int n in uses)
            {
                if (tree[n].Start < tree[decl].End || tree[n].End > tree[consumer].Start || RequestScope(n) != RequestScope(site) || !DatabaseLocalVisible(decl, n)) continue;
                int assignment = FindAncestor(n, "assignment_expression"), left = tree.Field(assignment, "left");
                if (Kind(left) == "member_access_expression" && tree.Field(left, "expression") == n && Name(left) is
                    "Method" or "Timeout" or "ContentType" or "ContentLength" or "ReadWriteTimeout") continue;
                int invocation = tree.Ancestors(n).FirstOrDefault(a => Kind(a) is "invocation_expression" or "object_creation_expression", -1);
                int fn = tree.Field(invocation, "function");
                if (WebRequestSend(Name(fn)) && tree.Field(fn, "expression") == n) continue;
                return false;
            }
            return true;
        }
    }

    private static bool WebRequestSend(string name) => name is "GetResponse" or "GetResponseAsync" or "GetRequestStream" or "GetRequestStreamAsync" or
        "BeginGetResponse" or "BeginGetRequestStream";

    private bool IsLegacyRequest(int site)
    {
        string value = Text(site);
        bool field = value.StartsWith("this.", StringComparison.Ordinal);
        string name = field ? value[5..] : value;
        if (Kind(site) == "cast_expression") return IsRequestType(Text(tree.Field(site, "type")));
        if (!Identifier(name)) return false;
        int local = -1, member = -1;
        foreach (int n in ReceiverDeclarations(name))
        {
            if (FindAncestor(n, "field_declaration") >= 0 && DbOwner(n) == DbOwner(site))
            { if (member < 0) member = n; }
            else if (!field && tree[n].End <= tree[site].Start && (DatabaseLocalVisible(n, site) || Kind(n) == "parameter" && FlowScope(n) == FlowScope(site))) local = n;
        }
        int decl = local >= 0 ? local : member;
        if (decl < 0) return false;
        string type = Text(tree.Field(Kind(decl) == "parameter" ? decl : tree[decl].Parent, "type")).Trim();
        if (type != "var") return IsRequestType(type);
        int fn = tree.Field(Initializer(decl), "function");
        if (Kind(fn) != "identifier") return false;
        int[] helpers = [.. methods.Where(m => DbOwner(m) == DbOwner(site) && Name(m) == Text(fn)).Take(2)];
        return helpers.Length == 1 && IsRequestType(Text(tree.Field(helpers[0], "returns")));

        bool IsRequestType(string spelling)
        {
            string type = spelling.Trim().TrimEnd('?');
            if (type.StartsWith("global::", StringComparison.Ordinal)) type = type[8..];
            foreach (string directive in usings)
            {
                int eq = directive.IndexOf('=');
                if (eq < 0 || directive[(directive.StartsWith("globalusing", StringComparison.Ordinal) ? 11 : 5)..eq] != type) continue;
                string alias = directive[(eq + 1)..].TrimEnd(';');
                if (alias.StartsWith("global::", StringComparison.Ordinal)) alias = alias[8..];
                return Canonical(alias);
            }
            if (Canonical(type)) return true;
            if (!Canonical("System.Net." + type) || !Imports("System.Net") || declaredTypes.Contains(type)) return false;
            return !tree.Ancestors(site).SelectMany(n => Children(n, "type_parameter_list")).SelectMany(n => Children(n, "type_parameter")).Any(n => Name(n) == type);
        }
        static bool Canonical(string s) => s is "System.Net.WebRequest" or "System.Net.HttpWebRequest" or "System.Net.FtpWebRequest" or "System.Net.FileWebRequest";
    }
}
