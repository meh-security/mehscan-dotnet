namespace Mehscan;

internal sealed partial class PythonDocument
{
    private const string FilesystemRead = "python-filesystem-read";
    private const string FilesystemWrite = "python-filesystem-write";
    private const string PathCanonicalization = "python-path-canonicalization";
    private const string HtmlOutput = "python-html-output";
    private const string HtmlEncoding = "python-html-encoding";
    private const string RedirectValidation = "python-redirect-destination-validation";
    private const string UnsafeYaml = "python-unsafe-yaml-deserialization";
    internal const string UnspecifiedYaml = "python-unspecified-yaml-loader";
    private const string RestrictedYaml = "python-deserialization-restriction";
    private const string XmlParser = "python-sax-external-entity-parser";
    private const string XPath = "python-lxml-xpath-query";
    private static readonly RuleDefinition HttpTls = new("python-http-tls-verification-disabled", "security_configuration", "tls_configuration",
        "high", 1, ["CWE-295"], ["tls", "certificate-validation", "python", "review"], []);
    private static readonly RuleDefinition JinjaEvaluation = new("python-jinja-dynamic-template-evaluation", "sink", "template_evaluation",
        "high", 1, ["CWE-1336"], ["python", "jinja", "dynamic-template"], []);
    internal static readonly RuleDefinition[] PrimitiveRules = [HttpTls, JinjaEvaluation];

    internal static bool SupportsBoundary(string id) => id is FilesystemRead or PathCanonicalization or HtmlOutput or HtmlEncoding or
        "python-http-redirect" or RedirectValidation or "python-url-parsing" or UnsafeYaml or UnspecifiedYaml or RestrictedYaml or XmlParser;

    internal static bool FilesystemProducerResearch(string? rule, string? canonical) => rule == FilesystemRead ||
        rule == FilesystemWrite && canonical is not ("os.remove" or "os.unlink" or "shutil.copy" or "shutil.copy2" or "shutil.move");

    private void AddPrimitiveBoundary(int call, int function, ResolvedSymbol? symbol, Action<string, int, Dictionary<string, int>, ResolvedSymbol?> emit)
    {
        if (symbol == null)
        {
            if (Kind(function) == "attribute" && !MemberWritten(function))
                AddMemberBoundary(call, function, emit);
            return;
        }

        string canonical = symbol.Canonical;
        switch (canonical)
        {
            case "open" or "io.open" or "codecs.open" or "aiofiles.open":
                var file = Args(call);
                int path = file.Operand(0, canonical is "codecs.open" or "aiofiles.open" ? "filename" : "file");
                EmitOpen(call, path, file, 1, symbol, emit);
                return;
            case "yaml.load" or "yaml.load_all" or "yaml.safe_load" or "yaml.safe_load_all" or "yaml.unsafe_load" or "yaml.unsafe_load_all":
                AddYamlBoundary(call, symbol, emit);
                return;
            case "django.utils.html.format_html":
                if (HtmlEncoder(call) is {} formatter) emit(HtmlEncoding, call, new() { ["value"] = formatter.Value }, symbol);
                return;
            case "eval":
                var eval = Args(call);
                int body = eval.Operand(0, "source");
                if (body >= 0 && DictionaryItems(eval.Operand(1, "globals")) is {} globals &&
                    globals.TryGetValue("__builtins__", out int builtins) && DictionaryItems(builtins) is { Count: 0 })
                    emit(DynamicRestriction, call, new() { ["code"] = body }, symbol);
                return;
            case "django.http.HttpResponse" or "django.http.response.HttpResponse" or "flask.Response" or "flask.wrappers.Response" or
                 "starlette.responses.HTMLResponse" or "fastapi.responses.HTMLResponse":
                AddHtmlResponse(call, symbol, emit);
                return;
            case "flask.render_template_string" or "flask.templating.render_template_string":
                int template = Args(call).Operand(0, "source");
                if (template >= 0) emit(JinjaEvaluation.Id, call, new() { ["template"] = template }, symbol);
                return;
            case "xml.dom.pulldom.parseString" or "xml.dom.pulldom.parse":
                AddXmlBoundary(call, symbol, emit);
                return;
        }
        if (Subprocess(canonical))
        {
            var process = Args(call);
            int sequence = StableContainer(process.Operand(0, "args"));
            if (!process.OpaqueKeywords && process.FixedPositionalCount && Kind(sequence) is ("list" or "tuple") &&
                (!process.HasKeyword("shell") || Kind(StableValue(process.Keyword("shell"))) == "false") &&
                Children(sequence).FirstOrDefault(-1) is >= 0 and var executable && String(StableValue(executable)) != null)
                emit(ArgumentSeparation, call, new() { ["command"] = executable, ["arguments"] = sequence }, symbol);
        }
        if (VerificationOption(canonical) && Args(call).Keyword("verify") is >= 0 and var verify && Kind(StableValue(verify)) == "false")
            emit(HttpTls.Id, verify, new() { ["verification"] = verify, ["operation"] = function }, symbol);
    }

    private PythonArguments Args(int call) => new(this, Field(call, "arguments"));

    private static bool VerificationOption(string canonical) => canonical is "requests.get" or "requests.post" or "requests.put" or "requests.patch" or
        "requests.delete" or "requests.head" or "requests.options" or "requests.request" or "httpx.Client" or "httpx.AsyncClient" or
        "httpx.get" or "httpx.post" or "httpx.put" or "httpx.patch" or "httpx.delete" or "httpx.head" or "httpx.options" or "httpx.request";

    private static bool AddCatalogOperands(string rule, PythonArguments args, Dictionary<string, int> operands)
    {
        if (rule != RedirectValidation) return true;
        int hosts = args.Operand(1, "allowed_hosts");
        if (hosts < 0) return false;
        operands.Add("allowlist", hosts);
        if (args.Operand(2, "require_https") is >= 0 and var https) operands.Add("require_https", https);
        return true;
    }

    private void AddYamlBoundary(int call, ResolvedSymbol symbol, Action<string, int, Dictionary<string, int>, ResolvedSymbol?> emit)
    {
        var args = Args(call);
        int payload = args.Operand(0, "stream");
        if (payload < 0) return;
        int loader = args.Operand(1, "Loader");
        string? known = Resolve(StableValue(loader), bindingModules)?.Canonical;
        string rule = symbol.Canonical switch
        {
            "yaml.safe_load" or "yaml.safe_load_all" => RestrictedYaml,
            "yaml.unsafe_load" or "yaml.unsafe_load_all" => UnsafeYaml,
            _ => known switch
            {
                "yaml.Loader" or "yaml.CLoader" or "yaml.UnsafeLoader" or "yaml.CUnsafeLoader" or
                "yaml.loader.Loader" or "yaml.loader.UnsafeLoader" or "yaml.cyaml.CLoader" or "yaml.cyaml.CUnsafeLoader" => UnsafeYaml,
                "yaml.SafeLoader" or "yaml.CSafeLoader" or "yaml.BaseLoader" or "yaml.CBaseLoader" or
                "yaml.loader.SafeLoader" or "yaml.loader.BaseLoader" or "yaml.cyaml.CSafeLoader" or "yaml.cyaml.CBaseLoader" => RestrictedYaml,
                _ => UnspecifiedYaml
            }
        };
        var operands = new Dictionary<string, int> { ["payload"] = payload };
        if (loader >= 0) operands.Add("loader", loader);
        emit(rule, call, operands, symbol);
    }

    private void AddHtmlResponse(int call, ResolvedSymbol symbol, Action<string, int, Dictionary<string, int>, ResolvedSymbol?> emit)
    {
        var args = Args(call);
        if (args.OpaqueKeywords || !args.FixedPositionalCount) return;
        bool flask = symbol.Canonical.StartsWith("flask.", StringComparison.Ordinal);
        bool django = symbol.Canonical.StartsWith("django.", StringComparison.Ordinal);
        int content = args.Operand(0, flask ? "response" : "content");
        if (content < 0) return;
        int media = django ? args.Operand(1, "content_type") : args.Operand(3, flask ? "mimetype" : "media_type");
        if (flask && args.Operand(4, "content_type") is >= 0 and var contentType) media = contentType;
        media = StableValue(media);
        bool explicitType = media >= 0 && Kind(media) != "none";
        if (explicitType && MimeType(media) != "text/html") return;
        int headers = args.Operand(django ? 5 : 2, "headers");
        if (headers >= 0 && ResponseContentType(headers) is not "default" and var headerMedia)
        {
            if (headerMedia == "text/html" && (!explicitType || !django))
                emit(HtmlOutput, call, new() { ["content"] = content }, symbol);
            return;
        }
        emit(HtmlOutput, call, new() { ["content"] = content }, symbol);
    }

    private void AddFlaskHtmlReturns(Action<string, int, Dictionary<string, int>, ResolvedSymbol?> emit)
    {
        foreach (var (handler, registrations) in routedHandlers)
        {
            if (!registrations.Any(registration => registration.Framework == "flask")) continue;
            int body = Field(handler, "body");
            if (body < 0) continue;
            for (int site = body + 1; site < tree[body].Next; site++)
            {
                if (Kind(site) != "return_statement" || scopes[site] != handler) continue;
                int value = Children(site).FirstOrDefault(-1);
                int html = StableValue(value);
                if (!StringExpression(html) || String(html) != null || !HasHtmlMarkup(html)) continue;
                emit(HtmlOutput, site, new() { ["content"] = value }, null);
            }
        }
    }

    private bool HasHtmlMarkup(int expression)
    {
        for (int node = expression + 1; node < tree[expression].Next; node++)
        {
            if (Kind(node) != "string_content") continue;
            var at = tree[node];
            var text = source.Bytes.AsSpan(at.Start, at.End - at.Start);
            for (int opening = text.IndexOf((byte)'<'); opening >= 0; opening = text.IndexOf((byte)'<'))
            {
                text = text[(opening + 1)..];
                if (text.Length > 0 && (text[0] is >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z' or (byte)'!')) return true;
            }
        }
        return false;
    }

    private string? MimeType(int node) => String(StableValue(node))?.Split(';', 2)[0].Trim().ToLowerInvariant();

    private string? ResponseContentType(int headers)
    {
        headers = StableValue(headers);
        if (Kind(headers) == "none") return "default";
        if (Kind(headers) != "dictionary") return null;
        string? result = "default";
        foreach (int pair in Children(headers))
        {
            if (Kind(pair) != "pair" || String(Field(pair, "key")) is not {} key) return null;
            if (key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) result = MimeType(Field(pair, "value"));
        }
        return result;
    }

    private void AddXmlBoundary(int call, ResolvedSymbol symbol, Action<string, int, Dictionary<string, int>, ResolvedSymbol?> emit)
    {
        var args = Args(call);
        int payload = args.Operand(0, symbol.Canonical.EndsWith(".parse", StringComparison.Ordinal) ? "stream_or_string" : "string");
        int parser = args.Operand(1, "parser");
        int constructor = StableValue(parser);
        if (payload < 0 || Kind(constructor) != "call" || Resolve(Field(constructor, "function"), bindingModules)?.Canonical != "xml.sax.make_parser") return;
        int block = Field(scopes[call], "body");
        if (block < 0) return;
        int verification = -1;
        foreach (int prior in calls)
        {
            if (prior >= call) break;
            if (prior <= constructor || scopes[prior] != scopes[call]) continue;
            int function = Field(prior, "function");
            if (Kind(function) != "attribute" || Name(function, "attribute") != "setFeature" || MemberWritten(function) ||
                StableValue(Field(function, "object")) != constructor) continue;
            var settings = Args(prior);
            if (Resolve(StableValue(settings.Operand(0, "name")), bindingModules)?.Canonical != "xml.sax.handler.feature_external_ges") continue;
            int enabled = settings.Operand(1, "state");
            int statement = tree[prior].Parent;
            verification = Kind(statement) == "expression_statement" && tree[statement].Parent == block &&
                Kind(StableValue(enabled)) == "true" ? enabled : -1;
        }
        if (verification >= 0) emit(XmlParser, call, new() { ["payload"] = payload, ["parser"] = parser, ["external_entities"] = verification }, symbol);
    }

    private void AddMemberBoundary(int call, int function, Action<string, int, Dictionary<string, int>, ResolvedSymbol?> emit)
    {
        string method = Name(function, "attribute");
        if (method is "render" or "render_async")
        {
            if (method == "render_async" && !Awaited(call)) return;
            int template = StableValue(Field(function, "object"));
            if (Kind(template) == "call" && Resolve(Field(template, "function"), bindingModules) is
                { Canonical: "jinja2.Template" or "jinja2.environment.Template" } templateCtor &&
                Args(template).Operand(0, "source") is >= 0 and var templateSource)
                emit(JinjaEvaluation.Id, call, new() { ["template"] = templateSource }, MemberSymbol(function, templateCtor, method));
            return;
        }
        if (method is not ("read_text" or "read_bytes" or "write_text" or "write_bytes" or "unlink" or "open" or "resolve" or "absolute" or "xpath"))
            return;
        int receiver = Field(function, "object");
        if (method == "xpath")
        {
            int expression = Args(call).Operand(0, "_path");
            if (expression >= 0 && LxmlReceiver(receiver, 5) is {} constructor)
                emit(XPath, call, new() { ["expression"] = expression }, MemberSymbol(function, constructor, method));
            return;
        }
        if (PathObject(receiver) is not {} owned) return;
        var symbol = MemberSymbol(function, owned.Constructor, method);
        if (method == "open")
            EmitOpen(call, owned.Path, Args(call), 0, symbol, emit);
        else if (method is "resolve" or "absolute")
            emit(PathCanonicalization, call, new() { ["value"] = owned.Path }, symbol);
        else
            emit(method is "read_text" or "read_bytes" ? FilesystemRead : FilesystemWrite, call, new() { ["path"] = owned.Path }, symbol);
    }

    private void EmitOpen(int call, int path, PythonArguments args, int modePosition, ResolvedSymbol symbol,
        Action<string, int, Dictionary<string, int>, ResolvedSymbol?> emit)
    {
        if (path < 0) return;
        int mode = args.Operand(modePosition, "mode");
        if (mode < 0)
        {
            if (!args.OpaqueKeywords && args.FixedPositionalCount && !args.HasKeyword("mode")) emit(FilesystemRead, call, new() { ["path"] = path }, symbol);
            return;
        }
        if (!TryFileMode(mode, out bool reads, out bool writes) && !GuardedFileMode(mode, call, out reads, out writes)) return;
        var operands = new Dictionary<string, int> { ["path"] = path, ["mode"] = mode };
        if (reads) emit(FilesystemRead, call, operands, symbol);
        if (writes) emit(FilesystemWrite, call, operands, symbol);
    }

    private bool TryFileMode(int mode, out bool reads, out bool writes, int depth = 3)
    {
        reads = writes = false;
        mode = StableValue(mode);
        if (depth > 0 && Kind(mode) == "conditional_expression" && Children(mode).ToArray() is [var yes, _, var no])
        {
            if (!TryFileMode(yes, out bool firstRead, out bool firstWrite, depth - 1) ||
                !TryFileMode(no, out bool secondRead, out bool secondWrite, depth - 1)) return false;
            reads = firstRead || secondRead;
            writes = firstWrite || secondWrite;
            return true;
        }
        return ParseFileMode(String(mode), out reads, out writes);
    }

    private bool GuardedFileMode(int mode, int call, out bool reads, out bool writes)
    {
        reads = writes = false;
        int function = scopes[call];
        if (Kind(function) != "function_definition" || Kind(StableValue(mode)) != "identifier") return false;
        foreach (int statement in Children(Field(function, "body")).TakeWhile(statement => tree[statement].Next <= call).Take(16))
        {
            if (Kind(statement) != "if_statement" || Field(statement, "alternative") >= 0 ||
                Children(Field(statement, "consequence")).ToArray() is not [var exit] || Kind(exit) is not ("raise_statement" or "return_statement")) continue;
            int comparison = UnwrapSql(Field(statement, "condition"));
            if (Kind(comparison) != "comparison_operator" || Children(comparison).ToArray() is not [var candidate, var allowed] ||
                !tree.Children(comparison).Any(child => Kind(child) == "not in") || !SameValue(candidate, mode) ||
                LiteralStrings(allowed) is not { Length: > 0 and <= 12 } modes) continue;
            foreach (string literal in modes)
            {
                if (!ParseFileMode(literal, out bool read, out bool write)) return false;
                reads |= read;
                writes |= write;
            }
            return true;
        }
        return false;
    }

    private static bool ParseFileMode(string? literal, out bool reads, out bool writes)
    {
        reads = writes = false;
        if (literal is not { Length: > 0 and <= 4 }) return false;
        int accesses = 0;
        char access = 'r';
        foreach (char flag in literal)
        {
            if (flag is 'r' or 'w' or 'a' or 'x') { access = flag; accesses++; }
            else if (flag is not ('b' or 't' or '+')) return false;
        }
        if (accesses != 1 || literal.Distinct().Count() != literal.Length || literal.Contains('b') && literal.Contains('t')) return false;
        bool update = literal.Contains('+');
        reads = access == 'r' || update;
        writes = access != 'r' || update;
        return true;
    }

    private (int Path, ResolvedSymbol Constructor)? PathObject(int node)
    {
        node = StableValue(node);
        if (Kind(node) != "call" || Resolve(Field(node, "function"), bindingModules) is not
            { Canonical: "pathlib.Path" or "pathlib.PosixPath" or "pathlib.WindowsPath" } symbol) return null;
        var args = Args(node);
        return args.FixedPositionalCount && args.PositionalCount == 1 && args.Operand(0, null) is >= 0 and var path ? (path, symbol) : null;
    }

    private ResolvedSymbol? LxmlReceiver(int node, int depth)
    {
        if (depth == 0) return null;
        node = StableValue(node);
        if (Kind(node) != "call") return null;
        int function = Field(node, "function");
        if (Resolve(function, bindingModules) is { Canonical: "lxml.etree.Element" or "lxml.etree.fromstring" or "lxml.etree.XML" or
            "lxml.etree.HTML" or "lxml.etree.parse" or "lxml.etree.ElementTree" or "lxml.html.fromstring" or "lxml.html.parse" } known) return known;
        return Kind(function) == "attribute" && Name(function, "attribute") == "getroot" && !MemberWritten(function)
            ? LxmlReceiver(Field(function, "object"), depth - 1) : null;
    }

    private ResolvedSymbol MemberSymbol(int function, ResolvedSymbol owner, string method) =>
        owner with { Canonical = owner.Canonical + "." + method, Observed = Text(function) };

    private int StableValue(int node)
    {
        node = UnwrapSql(node);
        for (int depth = 0; depth < 8 && Kind(node) == "identifier" && Initializer(node) is >= 0 and var assigned; depth++)
            node = UnwrapSql(assigned);
        return node;
    }
}
