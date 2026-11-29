using AstGrep;

namespace Mehscan;

internal sealed partial class GoDocument
{
    private static bool Declarative(string id) => id is "go-uploaded-file-content" or "go-uploaded-file-path" or
        "go-uploaded-filename-validation" or "go-deserialization-restriction" or "go-dynamic-code-restriction" or
        "go-redirect-destination-validation" or "go-url-destination-validation" or "go-extended-dynamic-expression";

    private void CollectRules(PatternSet<RulePattern> rules)
    {
        foreach (var hit in Scanner.Matches(tree, source, rules, true, null, p => Declarative(p.Definition.Id)))
        {
            string id = hit.Rule.Definition.Id;
            if (!Valid(hit.Node) || !AcceptPattern(hit.Node, id)) continue;
            var operands = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var (role, capture) in hit.Rule.Captures)
                if (hit.Matcher.CaptureFirstNode(capture) is int n) operands.Add(role, n);
            Catalog(hit.Node, id, operands);
        }
    }

    private bool AcceptPattern(int n, string rule) => rule switch
    {
        "go-uploaded-file-content" or "go-uploaded-file-path" => Subtree(n).Any(i => Kind(i) == "selector_expression" &&
            Name(i, "field") == "MultipartForm" && Type(Field(i, "operand")) == "net/http.Request"),
        "go-uploaded-filename-validation" => Subtree(n).Any(i => Kind(i) == "call_expression" && Site(i).Canonical == "path/filepath.Base"),
        "go-deserialization-restriction" => Site(n).Canonical == "encoding/json.Unmarshal",
        "go-dynamic-code-restriction" => Site(n).Canonical == "plugin.Open" && Site(Site(n).Arg(0)).Canonical == "path/filepath.Base",
        "go-redirect-destination-validation" => Subtree(n).Any(i => Kind(i) == "call_expression" && Site(i) is { Method: "IsAbs" } call && Type(call.Receiver) == "net/url.URL"),
        "go-url-destination-validation" => Subtree(n).Any(i => Kind(i) == "selector_expression" && Type(Field(i, "operand")) == "net/url.URL"),
        "go-extended-dynamic-expression" => Family(Type(Site(n).Receiver), "github.com/dop251/goja") || Family(Type(Site(n).Receiver), "github.com/traefik/yaegi"),
        _ => false
    };

    private ResolvedSymbol? Symbol(Call call, string id)
    {
        if (call.Canonical is not {} canonical || !definitions[id].Symbols.Any(s => s.Canonical == canonical)) return null;
        string alias = Text(call.Receiver);
        if (!imports.ContainsKey(alias)) return new(canonical, Text(call.Function), "fully_qualified", "medium");
        return new(canonical, Text(call.Function), alias == ImportName(call.Module!) ? "imported_namespace" : "alias", "high");
    }

    private void Symbols(Call call, string id)
    {
        var rule = definitions.GetValueOrDefault(id);
        var symbol = rule?.Symbols.FirstOrDefault(s => s.Canonical == call.Canonical);
        if (symbol == null || symbol.Captures.Values.Any(i => call.Arg(i) < 0)) return;
        Catalog(call.Node, id, symbol.Captures.ToDictionary(p => p.Key, p => call.Arg(p.Value)), Symbol(call, id));
    }

    private void CollectRequest(Call call)
    {
        string? type = MethodReceiver(call);
        bool request = type == "net/http.Request" && call.Method is "FormValue" or "PostFormValue" or "PathValue" or "Cookie" ||
            type == "github.com/gin-gonic/gin.Context" && call.Method is "PostForm" or "Query" or "Param" or "GetHeader" or "Cookie" ||
            Family(type, "github.com/labstack/echo") && call.Method is "QueryParam" or "Param" or "FormValue" ||
            type is "net/http.Header" or "net/url.Values" && call.Method == "Get" && RequestChain(call.Receiver);
        if (request && call.Arg(0) >= 0)
            Catalog(call.Node, "go-http-request-data", Operands(("name", call.Arg(0))));
        if (type == "net/http.Request" && call.Method == "FormFile" && call.Arg(0) >= 0)
            Catalog(call.Node, "go-file-upload-source", Operands(("field", call.Arg(0))));
        if (call.Canonical == "github.com/gorilla/mux.Vars" && Type(call.Arg(0)) == "net/http.Request")
            Synthetic(call.Node, "go-gorilla-mux-route-variables", "source", "http_request_data", Cwes("CWE-20"),
                ["http", "request", "gorilla-mux", "route"], Operands(("request", call.Arg(0))));
        if (call.Canonical is "net/http.HandleFunc" || type is "net/http.ServeMux" or "github.com/gorilla/mux.Router" && call.Method == "HandleFunc")
            if (call.Arg(1) >= 0) Catalog(call.Node, "go-http-entrypoint", Operands(("route", call.Arg(0)), ("handler", call.Arg(1))), Symbol(call, "go-http-entrypoint"));
        if (call.Method.StartsWith("Get", StringComparison.Ordinal) && call.Receiver >= 0 && call.Args.Length == 0 &&
            Lookup(call.Receiver) is { Type: >= 0, Value: < 0 } parameter && ProtoRequest(parameter.Type))
            Synthetic(call.Node, "go-grpc-request-accessor-source", "source", "rpc_request_data", Cwes("CWE-20"),
                ["grpc", "request", "protobuf"], Operands(("value", call.Node)), GrpcEngine, "high");
    }

    private bool RequestChain(int n, int depth = 0)
    {
        if (n < 0 || depth >= 6) return false;
        if (Type(n) == "net/http.Request") return true;
        return Kind(n) switch
        {
            "selector_expression" => RequestChain(Field(n, "operand"), depth + 1),
            "call_expression" => RequestChain(Site(n).Receiver, depth + 1),
            "identifier" => RequestChain(Initializer(n), depth + 1),
            "index_expression" => RequestChain(Field(n, "operand"), depth + 1),
            _ => false
        };
    }

    private void CollectSelectors()
    {
        for (int n = 0; n < tree.Count; n++)
        {
            if (Kind(n) == "selector_expression" && Name(n, "field") == "Filename" && Type(Field(n, "operand")) == "mime/multipart.FileHeader")
                Catalog(n, "go-uploaded-file-path", Operands(("filename", n)));
            if (Kind(n) != "index_expression") continue;
            int receiver = Field(n, "operand");
            if (Site(receiver) is { Method: "Query" } query && Type(query.Receiver) == "net/url.URL" && RequestChain(receiver) &&
                CredentialKey(Field(n, "index"))) AddQueryCredential(n);
            if (Type(receiver) == "net/url.Values" && Kind(receiver) == "selector_expression" && Name(receiver, "field") is "Form" or "PostForm" && RequestChain(receiver))
                Synthetic(n, "go-http-form-map-value-source", "source", "http_request_data", Cwes("CWE-20"), ["http", "request", "form"],
                    Operands(("value", n)), LdapEngine);
            int value = Kind(receiver) == "identifier" ? Initializer(receiver) : receiver;
            if (Kind(value) == "index_expression" && observations.ContainsKey(("go-http-form-map-value-source", value)))
                Synthetic(n, "go-http-form-indexed-value-source", "source", "http_request_data", Cwes("CWE-20"), ["http", "request", "form"],
                    Operands(("value", n)), LdapEngine);
        }
    }

    private void CollectWebCall(Call call)
    {
        string? target = call.Canonical;
        switch (target)
        {
            case "net/http.Get" or "net/http.Post" or "net/http.Head" or "net/http.NewRequest" or "net/http.NewRequestWithContext":
                Symbols(call, "go-outbound-http");
                break;
            case "net/http.Redirect":
                if (call.Arg(3) < 0) break;
                if (String(call.Arg(2)) is { Length: > 0 } location && location[0] == '/' &&
                    !location.StartsWith("//", StringComparison.Ordinal) && !location.Contains('\\') && !location.Any(char.IsControl))
                    Catalog(call.Node, "go-http-redirect", Operands(("location", call.Arg(2))), Symbol(call, "go-http-redirect"),
                        "validation", "redirect_destination_validation", ["http", "redirect", "constant-relative-destination", "control"]);
                else Catalog(call.Node, "go-http-redirect", Operands(("location", call.Arg(2))), Symbol(call, "go-http-redirect"),
                    tags: [.. definitions["go-http-redirect"].Tags, "review-origin:decision-critical", "review-language:go"]);
                break;
            case "net/url.Parse" or "net/url.ParseRequestURI":
                if (call.Arg(0) >= 0) Catalog(call.Node, "go-url-parsing", Operands(("value", call.Arg(0))));
                break;
            case "plugin.Open":
                if (call.Arg(0) >= 0) Catalog(call.Node, "go-dynamic-code", Operands(("code", call.Arg(0))), Symbol(call, "go-dynamic-code"));
                break;
            case "html.EscapeString" or "html/template.HTMLEscapeString":
                if (call.Arg(0) >= 0) Catalog(call.Node, "go-html-encoding", Operands(("value", call.Arg(0))));
                break;
            case "html/template.HTML" or "html/template.HTMLAttr" or "html/template.JS" or "html/template.JSStr" or "html/template.URL" or "html/template.CSS":
                if (call.Arg(0) >= 0)
                    Catalog(call.Node, "go-html-output", Operands(("content", call.Arg(0))), Symbol(call, "go-html-output"),
                        tags: [.. definitions["go-html-output"].Tags, "review-origin:decision-critical", "review-language:go"]);
                break;
            case "github.com/gin-gonic/gin.BasicAuth": Symbols(call, "go-gin-basic-authentication"); break;
            case "crypto/hmac.New": Symbols(call, "go-hash-algorithm-selection"); break;
        }
        string? receiver = MethodReceiver(call);
        if (call.Method == "Do" && receiver == "net/http.Client" && call.Arg(0) >= 0)
            Catalog(call.Node, "go-outbound-http", Operands(("request", call.Arg(0))));
        if (call.Method == "Decode" && call.Arg(0) >= 0)
        {
            int origin = OriginValue(call.Receiver);
            var decoder = Site(origin);
            if (receiver == "encoding/gob.Decoder" && decoder.Canonical == "encoding/gob.NewDecoder" && decoder.Arg(0) >= 0)
                Catalog(call.Node, "go-gob-deserialization", Operands(("payload", decoder.Arg(0)), ("type", call.Arg(0))), tags: GobTags);
            else DeferFieldConsumer(call, origin);
        }
        if (call.Method == "Enforce" && Family(receiver, "github.com/casbin/casbin") && call.Arg(2) >= 0)
            Catalog(call.Node, "go-casbin-authorization", Operands(("subject", call.Arg(0)), ("resource", call.Arg(1)), ("action", call.Arg(2))));
        CollectHttpPolicy(call, receiver);
    }

    private string[] GobTags => [.. definitions["go-gob-deserialization"].Tags, "loader-capability:structured-data",
        "deserialization-input:bytes-or-text", "deserialization-type-policy:explicit"];
}
