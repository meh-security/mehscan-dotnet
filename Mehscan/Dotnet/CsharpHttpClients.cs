using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string HttpClientCall = "csharp-httpclient-outbound-http", WebClientCall = "csharp-webclient-outbound-http",
        RequestUri = "csharp-http-request-uri", Dispatch = "csharp-http-request-dispatch", CallEngine = "mehscan csharp-call-summary 1";
    public static readonly string[] HttpClientRuleIds = [HttpClientCall, WebClientCall, RequestUri, Dispatch, WebRequestFactory, LegacyDispatch, "csharp-url-parsing",
        "csharp-url-destination-validation", "csharp-tls-certificate-validation"];
    private static readonly Lazy<PatternSet<RulePattern>> HttpClientPatterns = new(() => RuleCatalog.Compile([Language.Csharp],
        name => name.Replace('\\', '/') is "rules/cwe-918/url-parsing.yml" or "rules/cwe-918/url-destination-validation.yml" or "rules/cwe-295/tls-validation.yml",
        id => HttpClientRuleIds.Contains(id))[Language.Csharp]);

    public void CollectHttpClients()
    {
        if (tree.Source.IndexOf("Uri"u8) >= 0 || tree.Source.IndexOf("Certificate"u8) >= 0 || tree.Source.IndexOf("Host"u8) >= 0)
            foreach (var hit in Scanner.Matches(tree, source, HttpClientPatterns.Value, true, null)) AddCatalogObservation(hit);
        Dictionary<(int Scope, string Request), List<(int Site, int Endpoint, DotnetEvidence Item)>>? setters = null;
        bool requestType = !declaredTypes.Contains("HttpRequestMessage");
        if (requestType && tree.Source.IndexOf("RequestUri"u8) >= 0)
        {
            setters = [];
            for (int site = 0; site < tree.Count; site++)
            {
                if (Kind(site) != "assignment_expression" || Text(tree.Field(site, "operator")) != "=") continue;
                int left = tree.Field(site, "left"), value = tree.Field(site, "right");
                if (value < 0 || left < 0) continue;
                string? request = null;
                if (Kind(left) == "member_access_expression" && Name(left) == "RequestUri")
                {
                    request = CommandReceiver(left);
                    if (request == null || !TypedReceiver(site, request, ReceiverType.HttpRequestMessage)) continue;
                }
                else if (Text(left).Trim() == "RequestUri")
                {
                    int creation = tree.Ancestors(site).FirstOrDefault(n => Kind(n) is "object_creation_expression" or "implicit_object_creation_expression", -1);
                    if (creation < 0) continue;
                    request = Text(tree.Field(creation, "type")).Trim();
                    if (!MatchesReceiverType(request, ReceiverType.HttpRequestMessage))
                    {
                        int decl = FindAncestor(creation, "variable_declaration");
                        request = Text(tree.Field(decl, "type")).Trim();
                        if (!MatchesReceiverType(request, ReceiverType.HttpRequestMessage)) continue;
                    }
                }
                else continue;
                int endpoint = value;
                if (Kind(value) == "object_creation_expression" && Terminal(Text(tree.Field(value, "type")).Trim()) is "Uri" or "UriBuilder")
                    endpoint = Named(tree.Field(value, "arguments")).FirstOrDefault(value);
                var tags = HttpTags(["http", "network", "ssrf", "http-request-message", "request-uri-property", "typed-receiver"], endpoint, Literal(endpoint));
                var setter = AddObservation(site, endpoint, RequestUri, "sink", "outbound_network_request", "endpoint", ["CWE-918"], tags, CallEngine);
                setter.Captures!.Add("request", Capture(left) with { Text = request });
                var key = (FlowScope(site), request);
                if (!setters.TryGetValue(key, out var list)) setters.Add(key, list = []);
                list.Add((site, endpoint, setter));
            }
        }

        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            if (Kind(fn) != "member_access_expression") continue;
            string method = Name(fn).Split('<', 2)[0].Trim();
            bool send = method is "Send" or "SendAsync";
            bool web = method is "DownloadString" or "DownloadStringTaskAsync" or "DownloadData" or "DownloadDataTaskAsync" or "OpenRead" or "OpenReadTaskAsync";
            if (!send && !web && method is not ("GetAsync" or "GetStringAsync" or "GetByteArrayAsync" or "GetStreamAsync" or "PostAsync" or "PutAsync" or "PatchAsync" or "DeleteAsync")) continue;
            string name = Text(tree.Field(fn, "expression")).Trim();
            if (!Identifier(name) || send && !requestType) continue;
            int arg = Named(tree.Field(call, "arguments")).FirstOrDefault(-1);
            if (Kind(arg) == "argument") arg = Named(arg).FirstOrDefault(-1);
            if (arg < 0 || !(TypedReceiver(call, name, web ? ReceiverType.WebClient : ReceiverType.HttpClient) ||
                !web && PriorDatabaseDeclarations(call, name).Any(n => Compact(Text(n)).Contains(".CreateClient(")))) continue;
            if (!send)
            {
                var tags = HttpTags(["http", "network", "ssrf", web ? "webclient" : "httpclient", "typed-receiver"], arg, UnknownValue);
                AddObservation(call, arg, web ? WebClientCall : HttpClientCall, "sink", "outbound_network_request", "endpoint", ["CWE-918"], tags,
                    CallEngine, "medium", includeLiteral: false);
                continue;
            }

            var writes = setters?.GetValueOrDefault((FlowScope(call), Text(arg).Trim()));
            var producer = writes?.LastOrDefault(w => w.Site < call);
            if (producer is not { Item: not null } prior)
            {
                AddObservation(call, arg, Dispatch, "sensitive_operation", "outbound_network_request", "request", ["CWE-918"],
                    ["http", "network", "ssrf", "httpclient", "typed-receiver", "request-object-dispatch"], CallEngine, "medium", includeLiteral: false);
                continue;
            }
            string requestName = Text(arg).Trim();
            bool escaped = false;
            for (int n = tree[prior.Site].Next; n < call; n++)
                if (tree[n].Start > tree[prior.Site].End && tree[n].End < tree[call].Start &&
                    (Kind(n) == "assignment_expression" && Text(tree.Field(n, "left")).Trim() == requestName ||
                     Kind(n) == "invocation_expression" && Named(tree.Field(n, "arguments")).Any(a => Text(a).Trim() == requestName))) { escaped = true; break; }
            List<string> dispatchTags = ["http", "network", "ssrf", "http-request-message", "typed-receiver", "request-object-dispatch"];
            if (escaped) dispatchTags.Add("request-authority-after-hook-unresolved");
            var item = prior.Item with
            {
                Id = EvidenceId.For(file.Relative, Dispatch, tree[call].Start, tree[call].End), RuleId = Dispatch,
                Location = source.Locate(tree[call].Start, tree[call].End), RelatedEvidence = [prior.Item.Id],
                Tags = HttpTags(dispatchTags, prior.Endpoint, escaped ? UnknownValue : Literal(prior.Endpoint)),
                Context = prior.Item.Context with { Reachability = Reach(call), Literals = escaped ? null : prior.Item.Context.Literals }
            };
            Evidence.Add(item);
            if (Usable(item)) LinkInputParameters(prior.Endpoint, item);
        }
    }

    private string[] HttpTags(List<string> tags, int value, LiteralFact literal, bool redirect = false)
    {
        if (UrlPrefix(value) is {} prefix && prefix.All(c => char.IsAscii(c) && !char.IsControl(c)))
        {
            int scheme = prefix.StartsWith("https://", StringComparison.Ordinal) ? 8 : prefix.StartsWith("http://", StringComparison.Ordinal) ? 7 : 0;
            int end = scheme > 0 ? prefix.IndexOfAny(['/', '?', '#'], scheme) : -1;
            bool authority = end > scheme && prefix[scheme..end].All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or ':' or '[' or ']');
            if (authority) tags.Add("url-shape:fixed-http-authority");
            if (redirect && (authority || prefix.StartsWith('?') || prefix.StartsWith('#') || prefix.Length >= 2 && prefix[0] == '/' && prefix[1] != '/'))
                tags.Add("url-shape:fixed-navigation-prefix");
        }
        if (ReviewLanguageOperand(Text(value).Trim(), literal)) tags.AddRange(["review-origin:decision-critical", "review-language:csharp"]);
        return [.. tags];
    }

    private string? UrlPrefix(int n)
    {
        for (int depth = 0; depth < 16 && n >= 0; depth++)
        {
            if (Kind(n) is "argument" or "parenthesized_expression")
            {
                int[] children = [.. Named(n)];
                if (children.Length != 1) break;
                n = children[0];
            }
            else if (Kind(n) == "binary_expression")
            {
                int left = tree.Field(n, "left"), right = tree.Field(n, "right");
                if (left < 0 || right < 0 || !System.Text.Encoding.UTF8.GetString(tree.Source[tree[left].End..tree[right].Start]).Trim().Equals("+", StringComparison.Ordinal)) break;
                n = left;
            }
            else
            {
                string text = Text(n);
                if (Kind(n) != "string_literal" || text.Length < 2 || text[0] != '"' || text[^1] != '"') break;
                string body = text[1..^1];
                return body.IndexOfAny(['\\', '\'', '"', '{', '}']) >= 0 ? null : body;
            }
        }
        return null;
    }
}
