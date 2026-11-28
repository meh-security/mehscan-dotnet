namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string BodyStream = "csharp-http-request-body-stream", SectionBody = "csharp-multipart-section-body",
        SectionName = "csharp-multipart-content-disposition-filename", StreamCopy = "csharp-streamed-upload-file-copy",
        ReaderLimit = "csharp-multipart-reader-limit", RequestLimit = "csharp-request-upload-size-limit",
        StreamingEngine = "mehscan bounded-csharp-streaming-upload 1", MultipartReader = "Microsoft.AspNetCore.WebUtilities.MultipartReader";
    public static readonly string[] StreamingRuleIds = [BodyStream, SectionBody, SectionName, StreamCopy, ReaderLimit, RequestLimit];

    public void CollectStreamingUploads()
    {
        if (tree.Source.IndexOf("Body"u8) < 0 && tree.Source.IndexOf("RequestSizeLimit"u8) < 0) return;
        Dictionary<string, List<int>> readers = new(StringComparer.Ordinal), sections = new(StringComparer.Ordinal), dispositions = new(StringComparer.Ordinal);
        Dictionary<int, bool> controllers = [];
        bool multipart = tree.Source.IndexOf("ReadNextSectionAsync"u8) >= 0 || tree.Source.IndexOf("Limit"u8) >= 0;
        for (int n = 0; n < tree.Count; n++)
        {
            switch (Kind(n))
            {
                case "variable_declarator" when multipart:
                    int value = Initializer(n);
                    for (int child = Math.Max(n + 1, value); child < tree[n].Next; child++)
                    {
                        if (Kind(child) != "object_creation_expression" || !TypeIs(Text(tree.Field(child, "type")), MultipartReader)) continue;
                        int stream = UploadArguments(child).Skip(1).FirstOrDefault(-1);
                        if (Compact(Text(stream)) is not ("Request.Body" or "HttpContext.Request.Body")) continue;
                        Bind(readers, Name(n), n);
                        break;
                    }
                    BindSection(n, Name(n));
                    break;
                case "assignment_expression" when multipart:
                    int left = tree.Field(n, "left");
                    string target = Compact(Text(left));
                    if (Identifier(target)) BindSection(n, target);
                    else if (Kind(left) == "member_access_expression" && Name(left) is "BodyLengthLimit" or "HeadersCountLimit" or "HeadersLengthLimit" &&
                        Prior(readers, Compact(Text(tree.Field(left, "expression"))), n))
                    {
                        int limit = tree.Field(n, "right");
                        var item = Observe(n, left, ReaderLimit, "security_configuration", "file_upload", "reader", ["CWE-400", "CWE-434"],
                            ["http", "multipart", "streaming", "limit", "review-context"]);
                        Extra(item, "limit", limit);
                    }
                    break;
                case "invocation_expression":
                    int fn = tree.Field(n, "function");
                    if (Kind(fn) != "member_access_expression") break;
                    int receiver = tree.Field(fn, "expression");
                    string method = Name(fn);
                    if (method == "TryParse" && multipart && TypeIs(Text(receiver), "Microsoft.Net.Http.Headers.ContentDispositionHeaderValue"))
                    {
                        int[] args = [.. UploadArguments(n).Take(2)];
                        if (args.Length != 2 || Kind(args[0]) != "member_access_expression" || Name(args[0]) != "ContentDisposition" ||
                            !Prior(sections, Compact(Text(tree.Field(args[0], "expression"))), n)) break;
                        string output = Text(args[1]).Trim();
                        if (output.StartsWith("out ", StringComparison.Ordinal)) output = output[4..];
                        if (output.StartsWith("var ", StringComparison.Ordinal)) output = output[4..];
                        if (Identifier(output)) Bind(dispositions, output, n);
                    }
                    else if (method is "CopyTo" or "CopyToAsync" && (IsRequestBody(receiver) || Name(receiver) == "Body" && Prior(sections, Compact(Text(tree.Field(receiver, "expression"))), n)))
                    {
                        int dest = FirstArgument(n);
                        if (dest < 0 || !FileDestination(n, dest)) break;
                        var item = Observe(n, receiver, StreamCopy, "sink", "file_upload", "content", ["CWE-434"], ["http", "multipart", "streaming", "upload", "file-storage"]);
                        Extra(item, "destination", dest);
                    }
                    break;
                case "member_access_expression":
                    int obj = tree.Field(n, "expression");
                    switch (Name(n))
                    {
                        case "Body" or "BodyReader" when IsRequestBody(n):
                            Observe(n, n, BodyStream, "source", "http_request_data", "value", ["CWE-20"], ["http", "request-body", "stream", "attacker-controlled"]); break;
                        case "Body" when Prior(sections, Compact(Text(obj)), n):
                            Observe(n, n, SectionBody, "source", "uploaded_file_content", "content", ["CWE-434"], ["http", "multipart", "streaming", "upload", "content"]); break;
                        case "Value" when Kind(obj) == "member_access_expression" && Name(obj) is "FileName" or "FileNameStar" &&
                            Prior(dispositions, Text(tree.Field(obj, "expression")).Trim(), n):
                            Observe(n, n, SectionName, "source", "uploaded_file_path", "path", ["CWE-434", "CWE-22"], ["http", "multipart", "upload", "filename", "attacker-controlled"]); break;
                    }
                    break;
                case "attribute":
                    string attr = Compact(Text(n));
                    if (attr.StartsWith("RequestSizeLimit(", StringComparison.Ordinal) || attr.StartsWith("RequestFormLimits(", StringComparison.Ordinal) &&
                        attr.Contains("MultipartBodyLengthLimit=", StringComparison.Ordinal))
                        Observe(n, n, RequestLimit, "security_configuration", "file_upload", "limit", ["CWE-400", "CWE-434"], ["http", "upload", "request-limit", "review-context"]);
                    break;
            }
        }

        void BindSection(int node, string name)
        {
            if (readers.Count == 0) return;
            const string method = ".ReadNextSectionAsync(";
            string expr = Compact(Text(node));
            int methodAt = expr.IndexOf(method, StringComparison.Ordinal);
            if (methodAt < 0) return;
            string prefix = expr[..methodAt];
            string reader = prefix[(prefix.LastIndexOfAny(['=', '(']) + 1)..];
            if (reader.StartsWith("await", StringComparison.Ordinal)) reader = reader[5..];
            if (Prior(readers, reader, node)) Bind(sections, name, node);
        }
        static void Bind(Dictionary<string, List<int>> bindings, string name, int node)
        {
            if (!bindings.TryGetValue(name, out var nodes)) bindings.Add(name, nodes = []);
            nodes.Add(node);
        }
        bool Prior(Dictionary<string, List<int>> bindings, string name, int site)
        {
            if (!bindings.TryGetValue(name, out var nodes)) return false;
            int scope = FlowScope(site);
            return nodes.Exists(n => n >= scope && tree[n].Start < tree[site].Start);
        }
        bool IsRequestBody(int node)
        {
            if (Kind(node) != "member_access_expression" || Name(node) is not ("Body" or "BodyReader")) return false;
            int receiver = tree.Field(node, "expression");
            if (Compact(Text(receiver)) is not ("Request" or "HttpContext.Request"))
                return Kind(receiver) == "identifier" && ReceiverIs(node, receiver, "Microsoft.AspNetCore.Http.HttpRequest", inferConstruction: false);
            int owner = FindAncestor(node, "class_declaration");
            if (owner < 0) return false;
            if (controllers.TryGetValue(owner, out bool known)) return known;
            var type = tree.Text(owner);
            bool controller = type.IndexOf("[ApiController]"u8) >= 0 || tree.Source.IndexOf("using Microsoft.AspNetCore.Mvc;"u8) >= 0 && type.IndexOf("Controller"u8) >= 0;
            for (int i = owner + 1; !controller && i < tree[owner].Next; i++)
                if (Kind(i) == "base_list") controller = Compact(Text(i)).Contains("Controller", StringComparison.Ordinal);
            return controllers[owner] = controller;
        }
        bool FileDestination(int call, int dest)
        {
            if (ReceiverIs(call, dest, "System.IO.FileStream", inferConstruction: false)) return true;
            string text = Compact(Text(dest));
            if (text.StartsWith("File.Create(", StringComparison.Ordinal) || text.StartsWith("System.IO.File.Create(", StringComparison.Ordinal)) return true;
            if (!Identifier(text)) return false;
            int scope = FlowScope(call);
            foreach (int decl in ReceiverDeclarations(text).AsEnumerable().Reverse())
            {
                if (decl < scope || decl >= call || Kind(decl) != "variable_declarator") continue;
                int block = tree.Ancestors(decl).FirstOrDefault(i => Kind(i) is "block" or "for_statement" or "foreach_statement" or "using_statement" or "fixed_statement" or "switch_section", -1);
                if (block < 0 || call >= tree[block].Next) continue;
                string init = Compact(Text(decl));
                return init.Contains("=File.Create(", StringComparison.Ordinal) || init.Contains("=System.IO.File.Create(", StringComparison.Ordinal);
            }
            return false;
        }
        DotnetEvidence Observe(int node, int value, string rule, string kind, string capability, string role, string[] cwes, string[] tags) =>
            AddObservation(node, value, rule, kind, capability, role, cwes, tags, StreamingEngine, kind == "security_configuration" ? "medium" : "high");
        void Extra(DotnetEvidence item, string name, int value)
        {
            item.Captures!.Add(name, Capture(value));
            item.Context.Literals!.Add(name, Literal(value));
        }
    }

    private IEnumerable<int> UploadArguments(int call) =>
        Named(tree.Field(call, "arguments")).Select(n => Kind(n) == "argument" ? Named(n).LastOrDefault(n) : n);
}
