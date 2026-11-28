namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string HtmlEngine = "mehscan java-html-template-policy 1";
    private const string ResponseEntity = "org.springframework.http.ResponseEntity";
    private const string MediaType = "org.springframework.http.MediaType";
    private static readonly string[] EncodingMethods = ["forHtml", "forHtmlContent", "forHtmlAttribute", "forJavaScript", "forJavaScriptBlock",
        "forJavaScriptAttribute", "forUriComponent", "forCssString", "forCssUrl"];

    private void CollectOutput()
    {
        foreach (int n in operations)
        {
            if (!Valid(n) || Kind(n) != "method_invocation") continue;
            int receiver = Receiver(n);
            string method = Operation(n);
            if (method is "print" or "println" or "write" or "append" && Args(n) is [int content] &&
                ResponseWriter(receiver) is int response && response >= 0 && SetsHtml(response, n))
            {
                Html(n, "servlet-html-response-output", "sink", new() { ["content"] = content }, ["html", "xss", "servlet", "response-writer", method],
                    new("jakarta.servlet.http.HttpServletResponse.getWriter()." + method, Text(receiver) + "." + method, "alias", "high"));
            }
            else if (method == "body" && Args(n) is [int body] && ResponseEntityBuilder(receiver) &&
                ((BuilderMedia(receiver) is int media && media >= 0) ? HtmlMedia(media) : MethodProducesHtml(n)))
                Html(n, "spring-responseentity-html-output", "sink", new() { ["content"] = body }, ["html", "xss", "spring-mvc", "response-entity", "explicit-media-type"],
                    new(ResponseEntity + ".BodyBuilder.body", Text(receiver) + ".body", "alias", "high"));
            else if (method is "print" or "println" or "write" && Args(n) is [int output] &&
                (Instance(receiver, "jakarta.servlet.jsp.JspWriter") || Instance(receiver, "javax.servlet.jsp.JspWriter")))
                Html(n, "jsp-writer-html-output", "sink", new() { ["content"] = output }, ["html", "xss", "jsp", "response-writer", method]);
            else if (EncodingMethods.Contains(method) && StaticCall(n, "org.owasp.encoder.Encode") && Args(n) is [int input])
                Encoder(n, "owasp-contextual-encoding", "org.owasp.encoder.Encode", method switch
                {
                    "forHtmlAttribute" => "html_attribute", "forJavaScript" or "forJavaScriptBlock" or "forJavaScriptAttribute" => "javascript",
                    "forUriComponent" => "url_component", "forCssString" or "forCssUrl" => "css", _ => "html_text"
                }, input);
            else if (method is "htmlEscape" or "htmlEscapeDecimal" or "htmlEscapeHex" && StaticCall(n, "org.springframework.web.util.HtmlUtils") && Args(n) is [int spring, ..])
                Encoder(n, "spring-html-text-encoding", "org.springframework.web.util.HtmlUtils", "html_text", spring);
            else if (method == "escapeHtml4" && StaticCall(n, "org.apache.commons.text.StringEscapeUtils") && Args(n) is [int commons])
                Encoder(n, "commons-html4-encoding", "org.apache.commons.text.StringEscapeUtils", "html_text", commons);
            else if (method == "clean" && StaticCall(n, "org.jsoup.Jsoup") && Args(n) is [int fragment, .., int safelist] &&
                (Instance(safelist, "org.jsoup.safety.Safelist") || StaticCall(safelist, "org.jsoup.safety.Safelist")))
                Encoder(n, "jsoup-safelist-html-sanitization", "org.jsoup.Jsoup", "html_fragment", fragment);
            else if (method is "process" or "evaluate" or "mergeTemplate") TemplateRender(n, receiver, method);
        }
    }

    private int ResponseWriter(int n, int depth = 0)
    {
        if (depth >= 5) return -1;
        if (Lookup(n) is {} binding && Stable(binding, n)) return ResponseWriter(binding.Value, depth + 1);
        int receiver = Receiver(n);
        return Operation(n) == "getWriter" && ServletReceiver(receiver, "HttpServletResponse") ? receiver : -1;
    }

    private bool SetsHtml(int response, int sink)
    {
        int last = -1;
        foreach (int n in operations)
        {
            if (n >= sink) break;
            if (Operation(n) == "setContentType" && Method(n) == Method(sink) && SameValue(Receiver(n), response)) last = n;
        }
        return last >= 0 && !Guarded(last) && Args(last) is [int media] && HtmlMedia(media);
    }

    private bool HtmlMedia(int n) => Literal(n).Value is StringLiteral literal &&
        literal.Value.Split(';')[0].Trim().Equals("text/html", StringComparison.OrdinalIgnoreCase) ||
        IsConstant(n, MediaType, "TEXT_HTML") || IsConstant(n, MediaType, "TEXT_HTML_VALUE");

    private bool ResponseEntityBuilder(int n, int depth = 0)
    {
        if (depth >= 5) return false;
        if (Lookup(n) is {} b && Stable(b, n)) return ResponseEntityBuilder(b.Value, depth + 1);
        return Operation(n) is "ok" or "status" or "accepted" or "badRequest" && StaticCall(n, ResponseEntity) ||
            Operation(n) is "contentType" or "header" or "headers" && ResponseEntityBuilder(Receiver(n), depth + 1);
    }

    private int BuilderMedia(int n, int depth = 0)
    {
        if (depth >= 5) return -1;
        if (Lookup(n) is {} b && Stable(b, n)) return BuilderMedia(b.Value, depth + 1);
        return Operation(n) == "contentType" ? Args(n).FirstOrDefault(-1) :
            Kind(n) == "method_invocation" ? BuilderMedia(Receiver(n), depth + 1) : -1;
    }

    private bool MethodProducesHtml(int n) => Kind(tree[n].Parent) == "return_statement" &&
        Annotations(Method(n)).Where(IsSpringRoute).Any(annotation => HtmlMedia(AnnotationValue(annotation, "produces")));

    private void Html(int n, string rule, string kind, Dictionary<string, int> captures, string[] tags, ResolvedSymbol? symbol = null, string capability = "html_output") =>
        Add(n, "java-" + rule, kind, capability, captures, ["CWE-79"], tags, "high", HtmlEngine, symbol);

    private void Encoder(int n, string rule, string type, string context, int value) =>
        Html(n, rule, "sanitizer", new() { ["value"] = value }, ["html", "xss", "output-protection", context], Symbol(n, type), "html_encoding");

    private void TemplateRender(int n, int receiver, string method)
    {
        int[] args = Args(n);
        if (method == "process" && args.Length >= 2 && Instance(receiver, "org.thymeleaf.TemplateEngine"))
            Html(n, "thymeleaf-render-boundary", "resource", new() { ["template"] = args[0], ["model"] = args[1] }, ["html", "template", "thymeleaf", "autoescape-review"]);
        else if (method == "process" && args.Length >= 2 && Instance(receiver, "freemarker.template.Template"))
            Html(n, "freemarker-render-boundary", "resource", new() { ["model"] = args[0], ["writer"] = args[1] }, ["html", "template", "freemarker", "autoescape-review"]);
        else if (method == "mergeTemplate" && args.Length >= 4 && Instance(receiver, "org.apache.velocity.app.VelocityEngine"))
            Html(n, "velocity-render-boundary", "sensitive_operation", new() { ["template"] = args[0], ["encoding"] = args[1], ["context"] = args[2], ["writer"] = args[3] },
                ["html", "template", "velocity", "autoescape-review"]);
        else if (method == "evaluate" && args is [int model, int writer, int name, int template] &&
            (Instance(receiver, "org.apache.velocity.app.VelocityEngine") || StaticCall(n, "org.apache.velocity.app.Velocity")))
            Html(n, "velocity-render-boundary", "sensitive_operation", new() { ["template"] = template, ["log_tag"] = name, ["context"] = model, ["writer"] = writer },
                ["html", "template", "velocity", "autoescape-review"]);
    }
}
