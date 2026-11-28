using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string LegacyRequest = "csharp-webforms-request-data", HttpRequest = "csharp-http-request-data",
        ValidationOff = "csharp-mvc-request-validation-disabled", AllowHtml = "csharp-mvc-property-request-validation-bypass",
        ScriptInclude = "csharp-webforms-client-script-include", FilesCollection = "csharp-webforms-request-files",
        UploadStream = "csharp-webforms-upload-stream", UploadContent = "csharp-webforms-upload-content",
        UploadName = "csharp-webforms-uploaded-filename", PostedContent = "csharp-webforms-posted-file-content",
        PostedSave = "csharp-webforms-posted-file-save", UploadWrite = "csharp-webforms-upload-file-write",
        CookieIdentity = "csharp-sso-cookie-identity-source", CookieIssue = "csharp-unverified-sso-cookie-token-issuance";
    public static readonly string[] LegacyRuleIds = [HttpRequest, LegacyRequest, ValidationOff, AllowHtml, ScriptInclude,
        FilesCollection, UploadStream, UploadContent, UploadName, PostedContent, PostedSave, UploadWrite, CookieIdentity, CookieIssue];
    private static readonly Lazy<List<RulePattern>> RequestPatterns = new(() => RuleCatalog.Compile([Language.Csharp],
        name => name.Replace('\\', '/') == "rules/cwe-20/http-request-data.yml", id => id == HttpRequest)[Language.Csharp]);
    private static readonly string[] LegacyCollections = ["Request[", "Request.Params[", "Request.QueryString[", "Request.Form[",
        "Request.Cookies[", "HttpContext.Current.Request.Params[", "HttpContext.Current.Request.QueryString[",
        "HttpContext.Current.Request.Form[", "HttpContext.Current.Request.Cookies[", "Request.Unvalidated."];
    private const string LegacyEngine = "mehscan csharp legacy-web-and-cookie-trust 1";
    private readonly List<(int Node, DotnetEvidence Item)> requestValues = [];

    public void CollectLegacyWeb()
    {
        if (tree.Source.IndexOf("Request"u8) >= 0)
            foreach (var hit in Scanner.Matches(tree, source, RequestPatterns.Value, true, null))
                if (hit.Matcher.CaptureFirstNode(hit.Rule.Captures["name"]) is int key)
                {
                    var rule = hit.Rule.Definition;
                    LegacyObservation(hit.Node, key, rule.Id, rule.Kind, rule.Capability, "name", rule.Cwe, rule.Tags,
                        "ast-grep 0.45.1", rule.Confidence);
                }
        // The legacy pass recognizes explicit, file-local imports.
        bool web = usings.Contains("usingSystem.Web;");
        bool scripts = usings.Contains("usingSystem.Web.UI;") && tree.Source.IndexOf("RegisterClientScriptInclude"u8) >= 0;
        bool policy = usings.Contains("usingSystem.Web.Mvc;");
        if (web || scripts || policy)
        {
            bool page = false;
            for (int n = 0; n < tree.Count; n++)
            {
                string k = Kind(n);
                if (k is not ("class_declaration" or "struct_declaration")) continue;
                switch (Name(n))
                {
                    case "ClientScriptManager": scripts = false; break;
                    case "ValidateInputAttribute": case "AllowHtmlAttribute": policy = false; break;
                }
                if (k == "class_declaration" && !page && usings.Contains("usingSystem.Web.UI.WebControls;"))
                {
                    string bases = Compact(Text(Children(n, "base_list").FirstOrDefault(-1)));
                    page = bases == ":Page" || bases.Contains("System.Web.UI.Page", StringComparison.Ordinal);
                }
            }
            for (int n = 0; n < tree.Count; n++)
            {
                switch (Kind(n))
                {
                    case "element_access_expression" or "element_access" when web:
                        string access = Compact(Text(n));
                        if (Array.Exists(LegacyCollections, prefix => access.StartsWith(prefix, StringComparison.Ordinal)))
                            LegacyObservation(n, n, LegacyRequest, "source", "http_request_data", "value", ["CWE-20"],
                                ["aspnet", "webforms", "request", "attacker-controlled"]);
                        break;
                    case "attribute" when policy:
                        string? rule = Compact(Text(n)) switch { "ValidateInput(false)" => ValidationOff,
                            "AllowHtml" or "AllowHtmlAttribute" => AllowHtml, _ => null };
                        if (rule != null) LegacyObservation(n, n, rule, "resource", "http_request_handling", "setting",
                            ["CWE-20", "CWE-79"], ["aspnet-mvc", "request-validation", "bypass", "review-output-encoding"]);
                        break;
                    case "member_access_expression" when web: CollectUploadMember(n, page); break;
                }
            }
            foreach (int call in invocations) CollectLegacyCall(call, web, page, scripts);
        }
        if (tree.Source.IndexOf("FromBase64String"u8) >= 0 && tree.Source.IndexOf("JObject"u8) >= 0)
            foreach (int method in methods) CollectCookieIdentity(method);
    }

    private bool LegacyReceiver(int site, string receiver, string type, string? alternative = null)
    {
        foreach (int n in ReceiverDeclarations(receiver))
        {
            if (tree[n].Start >= tree[site].Start) break;
            int decl = Kind(n) == "parameter" ? n : tree[n].Parent;
            string name = Terminal(Compact(Text(tree.Field(decl, "type"))));
            if (name == type || name == alternative) return true;
        }
        return false;
    }

    private void CollectUploadMember(int node, bool page)
    {
        string name = Name(node);
        if (name is not ("Files" or "InputStream" or "FileName" or "FileBytes" or "FileContent")) return;
        int receiver = tree.Field(node, "expression");
        string spelling = Text(receiver).Trim();
        string? rule = name switch
        {
            "Files" when Compact(Text(node)) is "Request.Files" or "HttpContext.Current.Request.Files" => FilesCollection,
            "FileBytes" or "FileContent" when page => UploadContent,
            "InputStream" when LegacyReceiver(node, spelling, "HttpPostedFile", "HttpPostedFileBase") => UploadStream,
            "FileName" when page && Compact(spelling).EndsWith(".PostedFile", StringComparison.Ordinal) ||
                LegacyReceiver(node, spelling, "HttpPostedFile", "HttpPostedFileBase") => UploadName,
            _ => null
        };
        if (rule == UploadName) LegacyObservation(node, node, rule, "source", "uploaded_file_path", "path",
            ["CWE-434", "CWE-22"], ["webforms", "upload", "attacker-controlled", "filename"]);
        else if (rule != null) UploadSource(node, rule);
    }

    private void UploadSource(int node, string rule) => LegacyObservation(node, node, rule, "source", "uploaded_file_content",
        "content", ["CWE-434"], ["webforms", "upload", "attacker-controlled", "content"]);

    private void CollectLegacyCall(int call, bool web, bool page, bool scripts)
    {
        int fn = tree.Field(call, "function");
        string name = Name(fn);
        if (name is not ("RegisterClientScriptInclude" or "SaveAs" or "WriteAllBytes" or "WriteAllText")) return;
        int receiver = tree.Field(fn, "expression");
        string spelling = Compact(Text(receiver));
        int[] args = Named(tree.Field(call, "arguments")).ToArray();
        if (name == "RegisterClientScriptInclude" && scripts && args.Length > 0 &&
            (spelling == "Page.ClientScript" || spelling.StartsWith("Page.ClientScript.", StringComparison.Ordinal) ||
             spelling == "ClientScript" || spelling.StartsWith("ClientScript.", StringComparison.Ordinal) || LegacyReceiver(call, spelling, "ClientScriptManager")))
        {
            LegacyObservation(call, args[^1], ScriptInclude, "sink", "html_output", "content", ["CWE-79", "CWE-829"],
                ["webforms", "html", "script", "remote-script-include"]);
            return;
        }
        if (!web) return;
        bool save = name == "SaveAs" && args.Length == 1 && (spelling.EndsWith(".PostedFile", StringComparison.Ordinal) ||
            LegacyReceiver(call, Text(receiver).Trim(), "HttpPostedFile", "HttpPostedFileBase"));
        if (!save && !(page && args.Length >= 2 && name is "WriteAllBytes" or "WriteAllText" && spelling is "File" or "System.IO.File")) return;
        int content = save ? receiver : args[1];
        if (save && !requestValues.Any(x => x.Node == content && x.Item.Capability == "uploaded_file_content")) UploadSource(content, PostedContent);
        var sink = LegacyObservation(call, content, save ? PostedSave : UploadWrite, "sink", "file_upload", "content",
            ["CWE-434"], ["webforms", "upload", "file-storage"]);
        sink.Captures!.Add("destination", Capture(args[0]));
    }

    private void CollectCookieIdentity(int method)
    {
        var declarations = new List<(int Node, string Name, int Value, string Text)>();
        for (int n = method + 1; n < tree[method].Next; n++)
        {
            if (Kind(n) != "variable_declarator") continue;
            int name = tree.Field(n, "name"), value = Initializer(n);
            if (name >= 0 && value >= 0) declarations.Add((name, Text(name), value, Compact(Text(value))));
        }
        var cookie = declarations.Find(d => d.Text.StartsWith("HttpContext.Request.Cookies[", StringComparison.Ordinal) ||
            d.Text.StartsWith("Request.Cookies[", StringComparison.Ordinal) || d.Text.StartsWith("HttpContext.Current.Request.Cookies[", StringComparison.Ordinal));
        if (cookie.Name == null) return;
        var decoded = declarations.Find(d => d.Text == $"Convert.FromBase64String({cookie.Name})");
        if (decoded.Name == null) return;
        var json = declarations.Find(d => d.Text.StartsWith("JObject.Parse(", StringComparison.Ordinal) && d.Text.Contains(decoded.Name, StringComparison.Ordinal));
        if (json.Name == null) return;
        var identity = declarations.Find(d => d.Text == $"{json.Name}[\"auth_user\"]" || d.Text == $"{json.Name}[\"user_id\"]" || d.Text == $"{json.Name}[\"sub\"]");
        if (identity.Name == null) return;
        foreach (int call in invocations)
        {
            if (call <= identity.Node || call >= tree[method].Next) continue;
            int fn = tree.Field(call, "function");
            if (Kind(fn) != "member_access_expression" || Name(fn) is not ("createAccessToken" or "CreateAccessToken" or "GenerateToken")) continue;
            string receiver = Text(tree.Field(fn, "expression"));
            if (!ContainsIdentifier(tree.Field(call, "arguments"), identity.Name) && !declarations.Any(d => d.Name == receiver &&
                tree[d.Value].End < tree[call].Start && ContainsIdentifier(d.Value, identity.Name))) continue;
            var input = LegacyObservation(identity.Node, identity.Node, CookieIdentity, "source", "http_request_data", "value",
                ["CWE-20", "CWE-345"], ["cookie", "sso", "identity", "unsigned", "attacker-controlled"]);
            var sink = LegacyObservation(call, identity.Node, CookieIssue, "sink", "authentication", "unverified_token", ["CWE-345"],
                ["cookie", "sso", "identity", "token-issuance", "no-integrity-proof"],
                "mehscan csharp cookie identity bounded-node-identity-boundary", related: [input.Id]);
            if (Usable(input) && Usable(sink) && FlowScope(identity.Node) == FlowScope(call))
                AddInputPath(input, sink, [Alias(call, "unsigned SSO cookie identity selects an account and reaches token issuance")],
                    reason: "node_identity_boundary_relationship_is_syntactic");
            break;
        }
    }

    private bool ContainsIdentifier(int node, string name)
    {
        if (node >= 0)
            for (int n = node; n < tree[node].Next; n++) if (Kind(n) == "identifier" && Text(n) == name) return true;
        return false;
    }

    private DotnetEvidence LegacyObservation(int node, int operand, string rule, string kind, string capability, string role,
        string[] cwes, string[] tags, string engine = LegacyEngine, string confidence = "high", string[]? related = null)
    {
        int owner = EnclosingMethod(node);
        var item = new DotnetEvidence(EvidenceId.For(file.Relative, rule, tree[node].Start, tree[node].End), rule, kind, capability,
            source.Locate(tree[node].Start, tree[node].End), owner < 0 ? null : Name(owner), new() { [role] = Capture(operand) },
            cwes, tags, confidence, new("ast", engine, 1), new(false, Reach(node),
                (regions ??= new(source.Bytes)).At(tree[node].Start, tree[node].End), new() { [role] = Literal(operand) }), related);
        Evidence.Add(item);
        if (kind == "source" && Usable(item)) requestValues.Add((node, item));
        if (kind == "sink" && rule != CookieIssue && Usable(item)) LinkInputParameters(operand, item);
        return item;
    }
}
