namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string BrowserEngine = "ast-grep 0.45.1 + bounded-browser-boundary";
    private const string RandomEngine = "ast-grep 0.45.1 + bounded-node-randomness-policy";
    internal static readonly string[] BrowserRules = ["jquery-html-output", "react-dangerous-html-output", "browser-dom-html-output", "browser-navigation",
        "browser-url-source", "browser-storage-source", "lit-unsafe-html-output", "vue-inner-html-output", "solid-inner-html-output",
        "secure-security-randomness-control", "insecure-security-randomness"];

    private bool ValidSite(int n) => !errors.Any(e => Contains(e, n) || Contains(n, e));
    private void Procedural(int n, string family, string kind, string capability, Dictionary<string, int> operands,
        string[] cwes, string[] tags, string confidence, string engine, ResolvedSymbol? symbol = null, string? literalRole = null)
    {
        if (!ValidSite(n)) return;
        string id = Label + "-" + family;
        var captures = operands.ToDictionary(p => p.Key, p => Capture(p.Value));
        Dictionary<string, LiteralFact>? literals = literalRole == null ? null : new() { [literalRole] = Literal(operands[literalRole]) };
        observations[(id, n)] = new(EvidenceId.For(path, id, tree[n].Start, tree[n].End), id, kind, capability, Location(n), Enclosing(n),
            captures, cwes.Length > 0 ? cwes : null, tags, confidence, new("ast", engine, 1),
            new(false, Reach(n), new("always"), literals, runtime), symbol);
        operandsBySite[(id, n)] = operands;
    }

    private void CollectBrowser()
    {
        List<(int Node, string Family, string Observed, string Canonical, string[] Tags)> reads = [];
        var refs = new HashSet<string>(StringComparer.Ordinal);
        bool solid = bindings.Values.SelectMany(b => b).Any(b => b.Target?.StartsWith("solid-js", StringComparison.Ordinal) == true);
        for (int n = 0; n < tree.Count; n++)
        {
            if (Kind(n) is not ("variable_declarator" or "assignment_expression")) continue;
            int target = Field(n, Kind(n) == "variable_declarator" ? "name" : "left");
            int value = Field(n, Kind(n) == "variable_declarator" ? "value" : "right");
            if (Kind(value) == "call_expression" && Text(Callee(value)).EndsWith(".createRef", StringComparison.Ordinal))
                refs.Add(Compact(Text(target)) + ".current");
        }
        bool Dom(string receiver, int use)
        {
            receiver = receiver.TrimEnd('!');
            if (refs.Contains(receiver)) return true;
            if (receiver.StartsWith("document.") || receiver.StartsWith("window.document."))
                return Lookup(receiver.Split('.')[0], use) == null;
            if (Lookup(receiver, use) is not { Value: >= 0 } local) return false;
            int value = local.Value;
            while (Kind(value) is "non_null_expression" or "parenthesized_expression") value = Children(value).FirstOrDefault(-1);
            if (Kind(value) != "call_expression") return false;
            string fn = Member(Callee(value));
            return (fn is "document.querySelector" or "document.getElementById" or "document.getElementsByClassName" or "document.createElement" or
                "window.document.querySelector" or "window.document.getElementById" or "window.document.createElement") && Lookup(fn.Split('.')[0], use) == null;
        }
        for (int n = 1; n < tree.Count; n++)
        {
            string kind = Kind(n);
            if (kind == "pair" && Text(Field(n, "key")) == "__html")
            {
                int attr = tree.Ancestors(n).FirstOrDefault(i => Kind(i) == "jsx_attribute", -1);
                if (attr >= 0 && Text(Children(attr).FirstOrDefault(-1)) == "dangerouslySetInnerHTML")
                    Html(n, Field(n, "value"), "react-dangerous-html-output", "dangerouslySetInnerHTML", "React dangerouslySetInnerHTML",
                        ["browser", "react", "dangerously-set-inner-html", "xss"], Text(Field(tree[attr].Parent, "name")) == "style");
            }
            if (kind == "jsx_attribute" && solid && Children(n).ToArray() is [int key, int expression] && Text(key) == "innerHTML")
            {
                string element = Text(Field(tree[n].Parent, "name"));
                if (element.Length != 0 && char.IsAsciiLetterLower(element[0]) && !element.Contains('.'))
                    Html(n, Children(expression).FirstOrDefault(-1), "solid-inner-html-output", "Solid innerHTML", "Solid innerHTML JSX property",
                        ["browser", "solidjs", "trusted-markup", "explicit-raw-html", "xss"], element == "style");
            }
            if (kind == "member_expression" && Field(tree[n].Parent, "left") != n)
            {
                string observed = Member(n);
                string name = observed.StartsWith("window.") ? observed[7..] : observed.StartsWith("globalThis.") ? observed[11..] : observed;
                if ((name is "location.search" or "location.hash" or "location.href" || observed is "document.location.search" or
                    "document.location.hash" or "document.location.href" or "document.URL" or "document.documentURI" or "document.referrer" or "window.name") &&
                    Lookup(observed.Split('.')[0], n) == null)
                    reads.Add((n, "browser-url-source", observed, "browser input expression", ["browser", "trust-boundary", "url"]));
            }
            if (kind == "assignment_expression")
            {
                int left = Field(n, "left"), right = Field(n, "right");
                string observed = Compact(Text(left));
                if (observed is "location" or "window.location" or "globalThis.location" or "location.href" or "window.location.href" or "globalThis.location.href")
                {
                    if (Lookup(observed.Split('.')[0], n) == null) Navigation(n, right, observed, "Window.location");
                }
                else if (Kind(left) == "member_expression" && Text(Field(left, "property")) is "innerHTML" or "outerHTML" && Dom(Compact(Text(Field(left, "object"))), n))
                    Html(n, right, "browser-dom-html-output", observed, "Element.innerHTML", ["browser", "dom", "html", "xss"]);
            }
            if (kind != "call_expression") continue;
            string callee = Compact(Text(Callee(n)));
            var args = Children(Field(n, "arguments")).ToArray();
            var resolved = Resolve(callee, n);
            Randomness(n, callee, resolved.Name);
            if (args.Length == 0) continue;
            string member = Text(Field(Callee(n), "property"));
            if (member is "html" or "append" or "prepend" or "before" or "after" or "replaceWith" or "wrap" or "wrapAll" or "wrapInner")
            {
                int owner = Field(Callee(n), "object");
                if (Kind(owner) == "identifier" && ValueBinding(owner) is {} binding) owner = binding.Value;
                if (Kind(owner) == "call_expression" && Lookup(Member(Callee(owner)), owner)?.Target == "jquery")
                    Html(n, args[0], "jquery-html-output", "jQuery HTML insertion", "import-owned jQuery HTML insertion API",
                        ["browser", "jquery", "trusted-markup", "explicit-raw-html", "xss"]);
            }
            bool global = Lookup(callee.Split('.')[0], n) == null;
            string method = callee.StartsWith("window.") ? callee[7..] : callee.StartsWith("globalThis.") ? callee[11..] : callee;
            if (global && callee is "localStorage.getItem" or "window.localStorage.getItem" or "sessionStorage.getItem" or "window.sessionStorage.getItem")
                reads.Add((n, "browser-storage-source", method, method, ["browser", "storage", "persisted-client-data"]));
            else if (global && (method is "location.assign" or "location.replace" || callee is "window.open" or "globalThis.open"))
                Navigation(n, args[0], "Window." + method, "Window." + method);
            else if (global && method is "document.write" or "document.writeln" or "Document.parseHTMLUnsafe")
            {
                string name = method == "Document.parseHTMLUnsafe" ? method : "Document.write";
                Html(n, args[0], "browser-dom-html-output", name, name, ["browser", "dom", "html", "xss"]);
            }
            else if (callee.LastIndexOf('.') is int dot && dot > 0 && Dom(callee[..dot], n))
            {
                string name = callee[(dot + 1)..];
                if (name == "setAttribute" && args.Length > 1 && QuotedRoute(args[0]) is "href" or "src" && Literal(args[1]).State != "known")
                    Procedural(n, "browser-url-attribute-output", "sink", "html_output", new() { ["content"] = args[1] },
                        ["CWE-79"], ["browser", "dom", "url-attribute", "xss"], "high", BrowserEngine,
                        new("Element URL attribute", "Element URL attribute", "fully_qualified", "exact"), "content");
                if (name is "insertAdjacentHTML" && args.Length >= 2 || name == "setHTMLUnsafe")
                    Html(n, name == "insertAdjacentHTML" ? args[1] : args[0], "browser-dom-html-output", "Element." + name, "Element." + name, ["browser", "dom", "html", "xss"]);
            }
            else if (resolved.Name is "lit/directives/unsafe-html.js.unsafeHTML" or "lit-html/directives/unsafe-html.js.unsafeHTML" && args.Length == 1)
                Html(n, args[0], "lit-unsafe-html-output", "Lit unsafeHTML", "Lit unsafeHTML directive", ["browser", "lit", "trusted-markup", "explicit-raw-html", "xss"]);
            else if (args.Length >= 2 && resolved.Name is "react.createElement" or "vue.h")
            {
                bool react = resolved.Name == "react.createElement";
                int property = PropertyValue(args[1], react ? "dangerouslySetInnerHTML" : "innerHTML");
                int content = react ? PropertyValue(property, "__html") : property;
                if (content >= 0)
                    Html(n, content, react ? "react-dangerous-html-output" : "vue-inner-html-output",
                        react ? "React.createElement dangerouslySetInnerHTML" : "Vue h innerHTML",
                        react ? "React.createElement" : "Vue render-function innerHTML property",
                        react ? ["browser", "react", "dangerously-set-inner-html", "xss"] : ["browser", "vue", "trusted-markup", "explicit-raw-html", "xss"],
                        Kind(args[0]) == "string" && Module(args[0]) == "style");
            }
        }
        CollectResponseData(reads);
        CollectDecodedStorage(reads);
        var consumers = observations.Values.Where(e => e.Capability is "html_output" or "browser_navigation").Select(e => e.EnclosingSymbol).ToHashSet();
        foreach (var read in reads)
            if (VueSfc.Supports(path) || consumers.Contains(Enclosing(read.Node)))
                Procedural(read.Node, read.Family, "source", "browser_input", new() { ["value"] = read.Node }, ["CWE-20"], read.Tags, "medium", BrowserEngine,
                    new(read.Canonical, read.Observed, "fully_qualified", "exact"));
    }

    private static string Compact(string s) => string.Concat(s.Where(c => !char.IsWhiteSpace(c)));
    private int PropertyValue(int n, string key) => Children(n).Where(c => Kind(c) == "pair" && Text(Field(c, "key")) == key)
        .Select(c => Field(c, "value")).FirstOrDefault(-1);
    private void Navigation(int n, int value, string observed, string canonical)
    {
        if (value < 0 || Literal(value).State == "known") return;
        Procedural(n, "browser-navigation", "sink", "browser_navigation", new() { ["destination"] = value }, ["CWE-601"],
            ["browser", "navigation", "open-redirect"], "high", BrowserEngine, new(canonical, observed, "fully_qualified", "exact"), "destination");
    }
    private void Html(int n, int content, string family, string observed, string canonical, List<string> tags, bool style = false)
    {
        if (content < 0 || Literal(content).State == "known" || observations.Any(p => p.Key.Node == n && p.Value.Capability == "html_output")) return;
        if (style) tags.Add("raw-output-container:style");
        tags.AddRange(["browser-interpretation:html-markup", "html-boundary:dom-insertion"]);
        if (!style) tags.AddRange(["review-origin:decision-critical", "review-language:" + Label]);
        Procedural(n, family, "sink", "html_output", new() { ["content"] = content }, ["CWE-79"], [.. tags], "high", BrowserEngine,
            new(canonical, observed, "fully_qualified", "exact"), "content");
    }

    private static readonly string[] SecurityRoles = ["accesstoken", "activationcode", "apikey", "apitoken", "authtoken", "csrftoken", "invitecode",
        "nonce", "otp", "passwordreset", "resettoken", "salt", "sessionid", "sessionkey", "verificationcode", "verificationtoken"];
    private void Randomness(int n, string observed, string? resolved)
    {
        bool imported = Lookup(observed.Split('.')[0], n)?.Target != null;
        string? generator = resolved switch
        {
            "Math.random" => "math-random",
            "crypto.randomBytes" when imported => "crypto-random-bytes",
            "crypto.randomUUID" when imported => "crypto-random-uuid",
            "globalThis.crypto.getRandomValues" or "window.crypto.getRandomValues" or "self.crypto.getRandomValues" or
            "globalThis.crypto.randomUUID" or "window.crypto.randomUUID" or "self.crypto.randomUUID" => "web-crypto",
            _ => null
        };
        if (generator == null) return;
        foreach (int parent in tree.Ancestors(n))
        {
            int node = Kind(parent) switch
            {
                "variable_declarator" or "function_declaration" or "method_definition" => Field(parent, "name"),
                "assignment_expression" => Field(parent, "left"), "pair" => Field(parent, "key"), _ => -1
            };
            if (node < 0) continue;
            string role = string.Concat(Text(node).Where(char.IsLetterOrDigit)).ToLowerInvariant();
            if (!SecurityRoles.Any(role.Contains) && !(role == "token" && tree.Ancestors(n).TakeWhile(i => i > 0).Any(i =>
                new[] { "'/api/token'", "\"/api/token\"", "generatetoken", "createtoken", "issuetoken", "resettoken", "authtoken" }.Any(Compact(Text(i)).ToLowerInvariant().Contains)))) continue;
            bool weak = generator == "math-random";
            Procedural(n, weak ? "insecure-security-randomness" : "secure-security-randomness-control", weak ? "security_configuration" : "validation",
                "random_generation", new() { ["generator"] = n, ["lifecycle_role"] = node }, weak ? ["CWE-330"] : [],
                weak ? ["cryptography", "security-randomness", generator, "predictable-randomness", "recommendation:fix-application", "lifecycle-role:" + role]
                : ["cryptography", "security-randomness", "cryptographically-secure-generator", "recommendation:control-present", "lifecycle-role:" + role, generator],
                "high", RandomEngine);
            break;
        }
    }
}

internal sealed partial class JavaScriptDocument
{
    private void CollectResponseData(List<(int Node, string Family, string Observed, string Canonical, string[] Tags)> reads)
    {
        var responses = new HashSet<Binding>();
        var remoteState = new HashSet<(int Owner, string Field)>();
        int UnwrapAwait(int n) => Kind(n) == "await_expression" ? Children(n).FirstOrDefault(-1) : n;
        int Owner(int n) => tree.Ancestors(n).FirstOrDefault(i => Kind(i) is "class" or "class_declaration", -1);
        bool RemoteField(int n)
        {
            int root = n;
            while (Kind(root) is "member_expression" or "subscript_expression") root = Field(root, "object");
            return root != n && Kind(root) == "identifier" && ValueBinding(root) is {} b && responses.Contains(b);
        }
        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) != "variable_declarator") continue;
            int call = UnwrapAwait(Field(n, "value"));
            if (Kind(call) != "call_expression") continue;
            int callee = Callee(call);
            if (Text(Field(callee, "property")) != "json" || ValueBinding(Field(callee, "object")) is not {} response || Scope(response.Declaration) != Scope(n)) continue;
            int fetch = UnwrapAwait(response.Value);
            if (Kind(fetch) == "call_expression" && Resolve(Member(Callee(fetch)), fetch).Name == "fetch" && Lookup(Text(Field(n, "name")), n) is {} b) responses.Add(b);
        }
        foreach (int n in calls)
        {
            if (Member(Callee(n)) != "this.setState") continue;
            int state = Children(Field(n, "arguments")).FirstOrDefault(-1);
            foreach (int pair in Children(state))
                if (Kind(pair) == "pair" && RemoteField(Field(pair, "value")))
                    remoteState.Add((Owner(n), Text(Field(pair, "key"))));
        }
        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) is "member_expression" or "subscript_expression" && RemoteField(n))
                reads.Add((n, "browser-http-response-source", Normalize(Text(n)), "fetch response data", ["browser", "http-response", "remote-data"]));
            if (Kind(n) != "jsx_attribute" || Text(Children(n).FirstOrDefault(-1)) != "href") continue;
            string tag = Text(Field(tree[n].Parent, "name"));
            if (tag.Length == 0 || !char.IsAsciiLetterLower(tag[0]) || tag.Contains('.')) continue;
            int expr = Children(n).FirstOrDefault(i => Kind(i) == "jsx_expression", -1), content = Children(expr).FirstOrDefault(-1);
            if (content < 0 || Literal(content).State == "known") continue;
            string observed = Normalize(Text(content));
            string origin = Kind(content) == "identifier" && Lookup(observed, content) is {} binding && Function(Kind(binding.Declaration)) &&
                !writes.ContainsKey(observed) ? "unchanged-parameter" : Kind(content) is "template_string" or "binary_expression" ? "constructed" : "producer-unresolved";
            Procedural(n, "react-url-attribute-output", "sink", "html_output", new() { ["content"] = content }, ["CWE-79"],
                ["browser", "react", "url-attribute", "xss", tag is "a" or "area" ? "url-consumer:link-navigation" : "url-consumer:element-href", "link-origin:" + origin],
                "high", BrowserEngine, new("React href attribute", "React href attribute", "fully_qualified", "exact"), "content");
            if (observed.StartsWith("this.state.", StringComparison.Ordinal) && remoteState.Contains((Owner(content), observed[11..])))
                reads.Add((content, "react-response-state-source", observed, "React state derived from fetch response", ["browser", "react", "state", "http-response"]));
        }
    }
}

internal sealed partial class JavaScriptDocument
{
    private void CollectDecodedStorage(List<(int Node, string Family, string Observed, string Canonical, string[] Tags)> reads)
    {
        if (!moduleNames.Contains("jwt-decode")) return;
        var decoded = new HashSet<Binding>();
        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) is "variable_declarator" or "assignment_expression")
            {
                int lhs = Field(n, Kind(n) == "variable_declarator" ? "name" : "left");
                int rhs = Field(n, Kind(n) == "variable_declarator" ? "value" : "right");
                if (Kind(lhs) != "identifier" || Lookup(Text(lhs), n) is not {} binding) continue;
                decoded.Remove(binding);
                if (Kind(rhs) != "call_expression" || Resolve(Member(Callee(rhs)), rhs).Name is not ("jwt-decode" or "jwt-decode.jwtDecode")) continue;
                int arg = Children(Field(rhs, "arguments")).FirstOrDefault(-1);
                if (ValueBinding(arg) is not {} token || Kind(token.Value) != "call_expression" || Scope(n) != Scope(token.Declaration)) continue;
                string storage = Member(Callee(token.Value));
                if (Lookup(storage.Split('.')[0], token.Value) == null && storage is "localStorage.getItem" or "sessionStorage.getItem" or "window.localStorage.getItem" or "window.sessionStorage.getItem")
                    decoded.Add(binding);
            }
            else if (Kind(n) == "member_expression" && Field(tree[n].Parent, "object") != n)
            {
                string member = Member(n);
                if (member.Length == 0 || Lookup(member.Split('.')[0], n) is not {} binding || !decoded.Contains(binding) || Scope(binding.Declaration) != Scope(n)) continue;
                reads.Add((n, "browser-decoded-storage-source", member, "jwt-decode decoded browser storage", ["browser", "storage", "jwt-decode", "derived-client-data"]));
            }
        }
    }
}
