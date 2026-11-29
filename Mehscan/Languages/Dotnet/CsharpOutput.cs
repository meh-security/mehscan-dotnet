using System.Buffers;
using System.Text;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string Header = "csharp-raw-response-header", Disposition = "csharp-raw-content-disposition",
        GuardedHeader = "csharp-http-header-newline-rejection", TypedDisposition = "csharp-typed-content-disposition-control",
        StructuredLog = "csharp-structured-log-template-control",
        SensitiveLog = "csharp-sensitive-value-logging-review", HtmlFile = "csharp-aspnet-html-file-response";
    internal const string RenderedLog = "csharp-rendered-log-message";
    public static readonly string[] OutputRuleIds = [Header, Disposition, GuardedHeader, TypedDisposition,
        RenderedLog, StructuredLog, SensitiveLog, HtmlFile, BodyWrite, TrustedHtml, HtmlEncoding];
    private static readonly SearchValues<string> SensitiveTerms = SearchValues.Create(
        ["password", "passwd", "secret", "token", "apikey", "api_key", "authorization", "cookie", "ssn", "socialsecurity",
         "creditcard", "credit_card", "passport", "dateofbirth", "date_of_birth"], StringComparison.OrdinalIgnoreCase);
    private HashSet<string>? loggerWords, fileResultNames;

    public void CollectOutput()
    {
        CollectHtmlPatterns();
        bool headers = tree.Source.IndexOf("Headers"u8) >= 0 || tree.Source.IndexOf("FileNameStar"u8) >= 0;
        bool logging = tree.Source.IndexOf("ILogger"u8) >= 0 || tree.Source.IndexOf("using Serilog"u8) >= 0;
        bool files = tree.Source.IndexOf("File"u8) >= 0;
        if (!headers && !logging && !files) return;
        foreach (int call in invocations)
        {
            int function = tree.Field(call, "function");
            string method = Kind(function) == "member_access_expression" ? Name(function) : Text(function);
            if (headers && method is "Add" or "Append")
            {
                string receiver = Compact(Text(tree.Field(function, "expression")));
                if (receiver == "Response.Headers" || receiver.EndsWith(".Response.Headers", StringComparison.Ordinal))
                {
                    var args = Named(tree.Field(call, "arguments")).Take(2).ToArray();
                    if (args.Length == 2) AddHeader(call, args[1], QuotedValue(Text(args[0])));
                }
            }
            if (files && method == "File") CollectFileResponse(call, function);
            if (logging && method is "LogTrace" or "LogDebug" or "LogInformation" or "LogWarning" or "LogError" or "LogCritical"
                or "Verbose" or "Debug" or "Information" or "Warning" or "Error") CollectLog(call, function);
        }
        if (!headers) return;
        bool typed = false;
        for (int n = 0; n < tree.Count; n++)
        {
            if (!typed && Kind(n) == "object_creation_expression")
                typed = Compact(Text(n)).StartsWith("newContentDispositionHeaderValue(", StringComparison.Ordinal);
            if (Kind(n) != "assignment_expression") continue;
            int right = tree.Field(n, "right");
            if (right < 0) continue;
            string left = Compact(Text(tree.Field(n, "left")));
            if ((left.StartsWith("Response.Headers[", StringComparison.Ordinal) || left.Contains(".Response.Headers[")) && left.EndsWith(']'))
                AddHeader(n, right, QuotedValue(left[(left.LastIndexOf('[') + 1)..^1]));
            else if (typed && left.EndsWith(".FileNameStar", StringComparison.Ordinal))
                OutputObservation(n, right, TypedDisposition, "validation", "http_header_output", "header_value", "CWE-113",
                    ["http-header", "content-disposition", "typed-header-api", "encoded-filename"]);
        }
    }

    private static string? QuotedValue(string text)
    {
        text = text.Trim();
        return text.Length >= 2 && text[0] == '"' && text[^1] == '"' ? text[1..^1] : null;
    }

    private void AddHeader(int node, int operand, string? header)
    {
        bool disposition = string.Equals(header, "content-disposition", StringComparison.OrdinalIgnoreCase);
        bool guarded = RejectsNewlines(node, Compact(Text(operand)));
        OutputObservation(node, operand, guarded ? GuardedHeader : disposition ? Disposition : Header,
            guarded ? "validation" : "sink", "http_header_output", "header_value", "CWE-113",
            guarded ? ["http-header", "newline-rejection", "same-value", "terminating-guard"] :
            disposition ? ["http-header", "raw-header-value", "content-disposition", "filename-review"] : ["http-header", "raw-header-value"]);
    }

    private bool RejectsNewlines(int node, string value)
    {
        if (value.Length == 0 || value.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '_' or '.'))) return false;
        for (int child = node, parent = tree[node].Parent; parent >= 0; child = parent, parent = tree[child].Parent)
        {
            if (Kind(parent) is "method_declaration" or "lambda_expression") break;
            if (Kind(parent) != "block") continue;
            foreach (int prior in Children(parent, "if_statement"))
            {
                if (prior >= child) break;
                string cond = Compact(Text(tree.Field(prior, "condition")));
                bool rejects = cond.Contains(value + @".Contains('\r')") && cond.Contains(value + @".Contains('\n')") ||
                    cond.Contains(value + ".IndexOfAny(") && cond.Contains(@"'\r'") && cond.Contains(@"'\n'");
                if (rejects && Termination(tree.Field(prior, "consequence")) != null) return true;
            }
            break;
        }
        return false;
    }

    private void CollectLog(int node, int function)
    {
        if (Kind(function) != "member_access_expression") return;
        string receiver = Terminal(Compact(Text(tree.Field(function, "expression"))));
        if (!(string.Equals(receiver, "log", StringComparison.OrdinalIgnoreCase) && tree.Source.IndexOf("using Serilog"u8) >= 0) &&
            !(loggerWords ??= LoggerIdentifiers()).Contains(receiver)) return;
        int[] args = Named(tree.Field(node, "arguments")).ToArray();
        string[] texts = Array.ConvertAll(args, n => Text(n).Trim());
        int pos = Array.FindIndex(texts, s => s.StartsWith('"') || s.StartsWith("@\"") || s.StartsWith("$\"") || s.StartsWith("$@\"") || s.StartsWith("@$\""));
        if (pos < 0) pos = Array.FindIndex(texts, s => s.Length > 0 && !s.All(char.IsAsciiDigit) &&
            !s.StartsWith("LogLevel.", StringComparison.Ordinal) && !s.StartsWith("new EventId", StringComparison.Ordinal) &&
            s.ToLowerInvariant() is not ("exception" or "ex" or "e" or "eventid" or "event_id"));
        if (pos < 0) return;
        string msg = texts[pos];
        bool dynamic = msg.StartsWith('$') || QuotedValue(msg) == null && !(msg.StartsWith('@') && QuotedValue(msg[1..]) != null);
        if (dynamic || pos + 1 < args.Length)
            OutputObservation(node, args[pos], dynamic ? RenderedLog : StructuredLog, dynamic ? "sink" : "validation", "logging", "message",
                "CWE-117", dynamic ? ["logging", "rendered-message", "needs-verification"] : ["logging", "static-template", "structured-arguments"]);
        int sensitive = Array.FindIndex(texts, pos + 1, s => s.AsSpan().ContainsAny(SensitiveTerms));
        if (sensitive < 0 && dynamic && msg.AsSpan().ContainsAny(SensitiveTerms)) sensitive = pos;
        if (sensitive >= 0) OutputObservation(node, args[sensitive], SensitiveLog, "security_configuration", "logging", "sensitive_value", "CWE-532",
            ["logging", "sensitive-data", "needs-verification", "verify-redaction-and-access"]);
    }

    private HashSet<string> LoggerIdentifiers()
    {
        var words = new HashSet<string>(StringComparer.Ordinal);
        foreach (var line in Encoding.UTF8.GetString(tree.Source).AsSpan().EnumerateLines())
        {
            if (!line.Contains("ILogger", StringComparison.Ordinal)) continue;
            int start = 0;
            for (int i = 0; i <= line.Length; i++)
            {
                if (i < line.Length && (char.IsAsciiLetterOrDigit(line[i]) || line[i] == '_')) continue;
                if (i > start) words.Add(line[start..i].ToString());
                start = i + 1;
            }
        }
        return words;
    }

    private void CollectFileResponse(int node, int function)
    {
        string target = Compact(Text(function));
        bool owned;
        if (target is "File" or "base.File" or "this.File")
        {
            int owner = FindAncestor(node, "class_declaration");
            owned = owner >= 0 && Bases(owner).Select(n => Compact(Text(n))).Any(t =>
                t is "Microsoft.AspNetCore.Mvc.Controller" or "Microsoft.AspNetCore.Mvc.ControllerBase" or
                "global::Microsoft.AspNetCore.Mvc.Controller" or "global::Microsoft.AspNetCore.Mvc.ControllerBase" ||
                t is "Controller" or "ControllerBase" && Imports("Microsoft.AspNetCore.Mvc") && !ShadowsFileType(t))
                && !Children(owner, "declaration_list").SelectMany(n => Children(n, "method_declaration")).Any(n => Name(n) == "File");
        }
        else owned = target is "Microsoft.AspNetCore.Http.Results.File" or "global::Microsoft.AspNetCore.Http.Results.File" or
            "Microsoft.AspNetCore.Http.TypedResults.File" or "global::Microsoft.AspNetCore.Http.TypedResults.File" ||
            target is "Results.File" or "TypedResults.File" && Imports("Microsoft.AspNetCore.Http") && !ShadowsFileType(target[..^5]);
        if (!owned) return;
        int[] args = Named(tree.Field(node, "arguments")).ToArray();
        int Argument(int position, params ReadOnlySpan<string> names)
        {
            int arg = -1;
            foreach (int a in args) if (names.Contains(Name(a))) { arg = a; break; }
            if (arg < 0 && position < args.Length && tree.Field(args[position], "name") < 0) arg = args[position];
            return arg < 0 ? -1 : Named(arg).LastOrDefault(-1);
        }
        int content = Argument(0, "fileContents", "fileStream", "virtualPath", "path"), mime = Argument(1, "contentType");
        if (content < 0 || QuotedValue(Text(mime)) is not {} type) return;
        int split = type.IndexOf(';');
        if (!type.AsSpan(0, split < 0 ? type.Length : split).Trim().Equals("text/html", StringComparison.OrdinalIgnoreCase)) return;
        int download = Argument(2, "fileDownloadName");
        if (QuotedValue(Text(download)) is { Length: > 0 }) return;
        var item = OutputObservation(node, content, HtmlFile, "sink", "html_output", "content", "CWE-79",
            ["http", "response", "html", "file-response", "disposition-review", "aspnet-core"]);
        item.Captures!.Add("content_type", Capture(mime));
        if (download >= 0) item.Captures!.Add("download_name", Capture(download));
    }

    private bool ShadowsFileType(string name)
    {
        if (fileResultNames == null)
        {
            fileResultNames = new(StringComparer.Ordinal);
            for (int n = 0; n < tree.Count; n++)
                if (Kind(n) is "class_declaration" or "struct_declaration" or "variable_declarator" or "parameter" or "using_directive")
                    fileResultNames.Add(Name(n));
        }
        return fileResultNames.Contains(name);
    }

    private DotnetEvidence OutputObservation(int node, int operand, string rule, string kind, string capability, string role, string cwe, string[] tags)
    {
        int owner = EnclosingMethod(node);
        var item = new DotnetEvidence(EvidenceId.For(file.Relative, rule, tree[node].Start, tree[node].End), rule, kind, capability,
            source.Locate(tree[node].Start, tree[node].End), owner < 0 ? null : Name(owner), new() { [role] = Capture(operand) },
            [cwe], tags, "medium", new("ast", "mehscan csharp-output-policy 1", 1),
            new(false, Reach(node), (regions ??= new(source.Bytes)).At(tree[node].Start, tree[node].End)));
        Evidence.Add(item);
        if (kind == "sink" && Usable(item)) LinkInputParameters(operand, item);
        return item;
    }
}
