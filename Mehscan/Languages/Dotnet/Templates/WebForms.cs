using System.Globalization;
using static Mehscan.TemplateDocument;

namespace Mehscan;

internal static class WebForms
{
    private const string Engine = "mehscan webforms-inline-output 1";
    private const string Raw = "csharp-webforms-inline-raw-output", Encoded = "csharp-webforms-inline-encoding-control",
        Fixed = "csharp-webforms-literal-inline-output-control", Request = "csharp-webforms-inline-request-source",
        Disabled = "csharp-webforms-request-validation-disabled";
    public static readonly string[] RuleIds = [Raw, Encoded, Fixed, Request, Disabled];
    private static readonly string[] Encoders = ["HttpUtility.HtmlEncode(", "Server.HtmlEncode(", "WebUtility.HtmlEncode("];
    private static readonly string[] Requests = ["Request[", "Request.Params[", "Request.QueryString[", "Request.Form[",
        "Request.Headers[", "Request.RawUrl", "Request.Unvalidated.", "HttpContext.Current.Request."];

    public static void Collect(TemplateDocument doc)
    {
        foreach (var setting in new[] { "validaterequest=\"false\"", "validaterequest='false'" })
            foreach (int start in doc.Markers(setting, "<%--", "--%>", true))
            {
                var range = new Slice(start, start + setting.Length);
                doc.Add(range, range, Disabled, "resource", "http_request_handling", "setting",
                    ["webforms", "request-validation", "disabled", "review-output-encoding"], Engine);
            }

        int consumed = 0;
        foreach (int start in doc.Markers("<%", "<%--", "--%>"))
        {
            if (start < consumed || start + 2 >= doc.Text.Length || doc.Text[start + 2] is not ('=' or ':')) continue;
            int close = doc.Text.IndexOf("%>", start + 3, StringComparison.Ordinal);
            if (close < 0) break;
            consumed = close + 2;
            var range = new Slice(start, consumed);
            var argument = doc.Trim(start + 3, close);
            if (argument.Start == argument.End) continue;
            string value = doc.Value(argument).Trim();
            bool encoded = doc.Text[start + 2] == ':' || Encoders.Any(value.Contains);
            if (encoded || Literal(value))
            {
                doc.Add(range, argument, encoded ? Encoded : Fixed, "validation", encoded ? "html_encoding" : "html_output",
                    "encoded_value", ["webforms", "inline-output", "encoding-control"], Engine);
                continue;
            }

            var sink = doc.Add(range, argument, Raw, "sink", "html_output", "content",
                ["webforms", "inline-output", "explicit-raw-html", "recommendation:review-data-provenance"], Engine);
            if (!Requests.Any(value.Contains)) continue;
            var source = doc.Add(argument, argument, Request, "source", "http_request_data", "value",
                ["webforms", "request", "attacker-controlled", value.Contains("Request.Unvalidated") ? "request-validation-bypass" : "request-value"], Engine);
            var s = source.Location;
            var t = sink.Location;
            string key = string.Create(CultureInfo.InvariantCulture,
                $"{source.Id}\0{sink.Id}\0Direct\0Source\0{s.Start.ByteOffset}\0{s.End.ByteOffset}\0Sink\0{t.Start.ByteOffset}\0{t.End.ByteOffset}");
            doc.Paths.Add(new(EvidenceId.Hash("path-", key), source.Id, sink.Id, sink.Capability, ["CWE-79"], "direct",
                [new("source", s, source.Id), new("sink", t, sink.Id)], ["specialized_webforms_textual_scan"], new(Engine, 0)));
        }
    }
}
