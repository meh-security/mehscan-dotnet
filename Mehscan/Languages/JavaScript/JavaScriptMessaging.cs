namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private void CollectMessaging()
    {
        var registered = new Dictionary<int, bool>();
        var credentialed = new HashSet<Binding>();
        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) == "string" && EjsScripts.Supports(path) && tree.Text(n).IndexOf("MEHSCAN_TOKEN"u8) >= 0 && ValidSite(n))
            {
                Procedural(n, "ejs-credential-material-source", "source", "credential_material", new() { ["value"] = n }, ["CWE-20"],
                    ["browser", "ejs", "credential", "template-value"], "high", BrowserEngine, new("EJS credential template value", "EJS apiToken", "fully_qualified", "exact"));
                var e = observations[(Label + "-ejs-credential-material-source", n)];
                e.Captures!["value"] = new("<%-apiToken%>", e.Location);
            }
            if (Kind(n) == "assignment_expression")
            {
                int left = Field(n, "left"), right = Field(n, "right");
                string lhs = Member(left);
                if (lhs is "onmessage" or "window.onmessage" or "globalThis.onmessage" or "self.onmessage" && Lookup(lhs.Split('.')[0], n) == null)
                    registered[right] = false;
                if (Text(Field(left, "property")) == "withCredentials" && ValueBinding(Field(left, "object")) is {} binding)
                {
                    if (Kind(right) == "true") credentialed.Add(binding);
                    else credentialed.Remove(binding);
                }
            }
            if (Kind(n) != "call_expression") continue;
            int callee = Callee(n);
            string observed = Member(callee);
            var args = Children(Field(n, "arguments")).ToArray();
            if (args.Length == 0) continue;
            if (observed is "addEventListener" or "window.addEventListener" or "self.addEventListener" or "globalThis.addEventListener" &&
                Lookup(observed.Split('.')[0], n) == null && args.Length > 1 && QuotedRoute(args[0]) == "message") registered[args[1]] = false;
            int receiver = Field(callee, "object");
            if (observed.EndsWith(".postMessage", StringComparison.Ordinal) && args.Length > 1 && QuotedRoute(args[1]) == "*")
                Procedural(n, "browser-wildcard-message-send", "sink", "browser_message_send", new() { ["message"] = args[0] }, ["CWE-200"],
                    ["browser", "postmessage", "wildcard-origin", "information-disclosure"], "high", BrowserEngine,
                    new("Window.postMessage wildcard targetOrigin", "Window.postMessage(* targetOrigin)", "fully_qualified", "exact"));
            if (ValueBinding(receiver) is not {} obj) continue;
            string method = Text(Field(callee, "property"));
            if (Kind(obj.Value) == "new_expression" && Resolve(Member(Callee(obj.Value)), obj.Value).Name == "XMLHttpRequest" && Scope(n) == Scope(obj.Declaration))
            {
                if (method == "setRequestHeader" && string.Equals(QuotedRoute(args[0]), "authorization", StringComparison.OrdinalIgnoreCase)) credentialed.Add(obj);
                if (method == "send" && credentialed.Contains(obj))
                    Procedural(n, "browser-credentialed-request", "sink", "browser_credentialed_request", new() { ["request_data"] = args[0] }, ["CWE-352"],
                        ["browser", "csrf", "credentialed-request", "state-change"], "high", BrowserEngine, new("credentialed XMLHttpRequest", "XMLHttpRequest.send", "fully_qualified", "exact"));
            }
            if (method == "on" && args.Length > 1 && QuotedRoute(args[0]) != null && Kind(obj.Value) == "call_expression" &&
                Resolve(Member(Callee(obj.Value)), obj.Value).Name is "io" or "io.connect" or "socket.io-client" or "socket.io-client.io") registered[args[1]] = true;
        }
        foreach (var (fn, socket) in registered)
        {
            if (!Function(Kind(fn))) continue;
            int p = Field(fn, "parameter");
            if (p < 0) p = Parameters(fn).FirstOrDefault(-1);
            if (Kind(p) != "identifier") continue;
            string parameter = Text(p);
            var body = BodyNodes(fn).ToArray();
            int first = -1;
            foreach (int n in body.Where(v => Kind(v) == "member_expression"))
            {
                string expr = Member(n);
                if (Lookup(parameter, n)?.Declaration != fn || (socket ? !expr.StartsWith(parameter + ".", StringComparison.Ordinal) ||
                    expr.EndsWith(".toFixed", StringComparison.Ordinal) || Kind(tree[n].Parent) == "member_expression" : expr != parameter + ".data")) continue;
                Procedural(n, socket ? "browser-socket-message-source" : "browser-message-source", "source", "browser_input", new() { ["value"] = n }, ["CWE-20"],
                    socket ? ["browser", "websocket", "socket-event", "remote-message"] : ["browser", "postmessage", "cross-origin-input"],
                    "medium", BrowserEngine, new(socket ? "Socket event payload" : "MessageEvent.data", expr, "fully_qualified", "exact"));
                if (first < 0) first = n;
            }
            if (socket || first < 0) continue;
            foreach (int n in body.Where(v => Kind(v) == "binary_expression"))
            {
                if (Text(Field(n, "operator")) is not ("!=" or "!==")) continue;
                int left = Field(n, "left"), right = Field(n, "right");
                if (Member(right) == parameter + ".origin") (left, right) = (right, left);
                if (Member(left) != parameter + ".origin" || QuotedRoute(right) is null or "*") continue;
                int branch = tree.Ancestors(n).TakeWhile(i => i != fn).FirstOrDefault(i => Kind(i) == "if_statement" && Contains(Field(i, "condition"), n), -1);
                if (branch < 0 || !body.Any(v => Contains(Field(branch, "consequence"), v) && Kind(v) is "return_statement" or "throw_statement")) continue;
                Procedural(n, "browser-message-origin-validation", "validation", "authorization", new() { ["value"] = first, ["request_data"] = first },
                    ["CWE-346"], ["browser", "postmessage", "origin-validation", "control"], "high", BrowserEngine, new("MessageEvent.origin comparison", Normalize(Text(n)), "fully_qualified", "exact"));
            }
        }
    }
}
