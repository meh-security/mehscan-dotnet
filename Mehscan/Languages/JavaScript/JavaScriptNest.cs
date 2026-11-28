using AstGrep;

namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private sealed record NestDecorator(int Node, string Name, string Observed, int[] Arguments);
    private const string NestModule = "@nestjs/common.";
    private const string NestEngine = "ast-grep 0.45.1 + bounded-nestjs-boundary";

    private NestDecorator? Decorator(int node)
    {
        if (Kind(node) != "decorator") return null;
        int call = Children(node).FirstOrDefault(-1);
        if (Kind(call) != "call_expression") return null;
        string observed = Member(Callee(call));
        string? target = Resolve(observed, call).Name;
        return target?.StartsWith(NestModule, StringComparison.Ordinal) == true
            ? new(node, target[NestModule.Length..], observed, Children(Field(call, "arguments")).ToArray()) : null;
    }

    private NestDecorator[] Decorators(int owner)
    {
        var siblings = Children(tree[owner].Parent).TakeWhile(n => n != owner).Reverse().TakeWhile(n => Kind(n) == "decorator").Reverse();
        var attached = Children(owner).TakeWhile(n => Kind(n) == "decorator");
        return siblings.Concat(attached).Select(Decorator).OfType<NestDecorator>().ToArray();
    }

    private void CollectNest()
    {
        if (tree.Language == Language.Javascript || !moduleNames.Contains("@nestjs/common")) return;
        var routes = new Dictionary<string, List<JavaScriptRoute>>(StringComparer.Ordinal);
        var pipeSymbol = new ResolvedSymbol("ValidationPipe", "ValidationPipe", "alias", "high");
        void Emit(int node, string rule, string kind, string capability, Dictionary<string, int> operands, string[] tags,
            JavaScriptRoute? route = null, string? enclosing = null, string[]? cwe = null, ResolvedSymbol? symbol = null,
            string? overrideRole = null, string? value = null)
        {
            var key = (Label + "-nestjs-" + rule, node);
            if (!observations.TryGetValue(key, out var item))
            {
                Procedural(node, "nestjs-" + rule, kind, capability, operands, cwe ?? [], tags, "medium", NestEngine, symbol);
                if (!observations.TryGetValue(key, out item)) return;
                if (overrideRole != null) item.Captures![overrideRole] = new(value!, Location(node));
                item = item with { EnclosingSymbol = enclosing ?? item.EnclosingSymbol };
            }
            if (route != null && !(item.Context.HttpRoutes?.Contains(route) ?? false))
                item = item with { Context = item.Context with { HttpRoutes = [.. item.Context.HttpRoutes ?? [], route] } };
            observations[key] = item;
        }
        void Pipe(int site, IEnumerable<int> args, JavaScriptRoute? route)
        {
            if (!args.Any(a => Kind(a) == "new_expression" && Resolve(Member(Callee(a)), a).Name == NestModule + "ValidationPipe")) return;
            List<string> tags = ["http", "validation", "nestjs", "validation-pipe", "context-only"];
            if (route == null) tags.Add("global-pipe");
            string options = Compact(Text(site));
            foreach (var (option, tag) in new[] { ("whitelist", "whitelist"), ("forbidNonWhitelisted", "forbid-non-whitelisted"), ("transform", "transform") })
                if (options.Contains(option + ":true", StringComparison.Ordinal)) tags.Add(tag + ":true");
            Emit(site, route == null ? "global-validation-pipe" : "validation-pipe", "validation", "http_request_data",
                new() { ["pipe"] = site }, [.. tags], route, symbol: pipeSymbol);
        }
        foreach (int call in calls)
            if (Member(Callee(call)).EndsWith(".useGlobalPipes", StringComparison.Ordinal)) Pipe(call, Children(Field(call, "arguments")), null);
        for (int method = 1; method < tree.Count; method++)
        {
            if (Kind(method) != "method_definition") continue;
            int owner = tree.Ancestors(method).FirstOrDefault(n => Kind(n) is "class_declaration" or "abstract_class_declaration", -1);
            if (owner < 0) continue;
            var classDecorators = Decorators(Kind(tree[owner].Parent) == "export_statement" ? tree[owner].Parent : owner);
            var controller = classDecorators.FirstOrDefault(d => d.Name == "Controller");
            if (controller == null) continue;
            var methodDecorators = Decorators(method);
            var verb = methodDecorators.FirstOrDefault(d => d.Name is "Get" or "Post" or "Put" or "Patch" or "Delete" or "Options" or "Head" or "All");
            if (verb == null) continue;
            var combined = classDecorators.Concat(methodDecorators).ToArray();
            var guards = combined.Where(d => d.Name == "UseGuards").SelectMany(d => d.Arguments.Select(Text)).Distinct().Order(StringComparer.Ordinal).ToArray();
            string Segment(NestDecorator d) => d.Arguments.Length == 0 ? "" : QuotedRoute(d.Arguments[0])?.Trim('/') ?? "<dynamic>";
            var route = new JavaScriptRoute(verb.Name.ToUpperInvariant(), "/" + string.Join('/', new[] { Segment(controller), Segment(verb) }.Where(s => s.Length > 0)),
                Guards: guards.Length == 0 ? null : guards);
            string name = FunctionName(method);
            if (!routes.TryGetValue(name, out var registered)) routes.Add(name, registered = []);
            registered.Add(route);
            Emit(verb.Node, "http-entrypoint", "entrypoint", "http_request_handling", new() { ["route"] = verb.Node }, ["http", "entrypoint", "nestjs"], route, name);
            if (guards.Length != 0) Emit(verb.Node, "use-guards", "guard", "authentication", new() { ["guards"] = verb.Node },
                ["http", "guard", "nestjs", "needs-verification"], route, name, overrideRole: "guards", value: string.Join(',', guards));
            foreach (var d in combined.Where(d => d.Name == "UsePipes")) Pipe(d.Node, d.Arguments, route);
            var responses = new HashSet<string>(StringComparer.Ordinal);
            foreach (int p in Children(Field(method, "parameters")))
            {
                int ident = Field(p, "pattern");
                if (Kind(ident) != "identifier") continue;
                foreach (var d in Children(p).Select(Decorator).OfType<NestDecorator>())
                {
                    if (d.Name is "Res" or "Response") { responses.Add(Text(ident)); continue; }
                    if (d.Name is not ("Body" or "Query" or "Param" or "Headers" or "Ip" or "HostParam" or "Session" or "UploadedFile" or "UploadedFiles" or "Req" or "Request")) continue;
                    string? selector = d.Arguments.Length == 0 ? null : QuotedRoute(d.Arguments[0]);
                    Emit(ident, "request-parameter", "source", "http_request_data", new() { ["parameter"] = ident, ["value"] = ident },
                        ["http", "request", "attacker-controlled", "nestjs", "decorated-parameter"], route, cwe: ["CWE-20"],
                        symbol: new(d.Name, d.Observed, "alias", "high"), overrideRole: selector == null ? null : "selector", value: selector);
                }
            }
            foreach (int call in BodyNodes(method).Where(n => Kind(n) == "call_expression"))
            {
                var chain = Member(Callee(call)).Split('.');
                if (chain.Length != 2 || !responses.Contains(chain[0]) || chain[1] is not ("render" or "send" or "redirect")) continue;
                int arg = Children(Field(call, "arguments")).LastOrDefault(-1);
                bool redirect = chain[1] == "redirect";
                string capability = redirect ? "redirect" : "html_output";
                if (arg < 0 || observations.Any(pair => pair.Key.Node == call && pair.Value.Capability == capability)) continue;
                Emit(call, redirect ? "response-redirect" : "response-html-output", "sink", capability,
                    new() { [redirect ? "location" : "content"] = arg }, redirect && Literal(arg).State != "known"
                        ? ["http", "response", "nestjs", "decorated-response-parameter", "review-origin:decision-critical", "review-language:" + Label]
                        : ["http", "response", "nestjs", "decorated-response-parameter"], route,
                    cwe: [redirect ? "CWE-601" : "CWE-79"], symbol: new("@nestjs/common.Response", chain[0], "alias", "high"));
            }
        }
        foreach (var (key, item) in observations.ToArray())
            if (item.EnclosingSymbol != null && routes.TryGetValue(item.EnclosingSymbol, out var registered))
                observations[key] = item with { Context = item.Context with { HttpRoutes = (item.Context.HttpRoutes ?? []).Concat(registered).Distinct().ToArray() } };
    }

    private string? QuotedRoute(int n) => Kind(n) == "string" || Kind(n) == "template_string" && !Children(n).Any(i => Kind(i) == "template_substitution")
        ? Text(n) is { Length: >= 2 } literal ? literal[1..^1] : null : null;
}
