namespace Mehscan;

internal sealed record NativeHttpRoute(string Method, string Path, string Access, string[] Guards);

internal sealed partial class NativeDocument
{
    private const string DrogonEngine = "mehscan bounded-drogon-request-identity 1";
    private static readonly string[] RouteAuthCwe = ["CWE-306"];
    private static readonly string[] RouteOwnerCwe = ["CWE-639"];
    private sealed record DrogonRegistration(NativeDocument Doc, Call Call, string Handler, string Method, string Path,
        string[] Filters, int ParameterCount);
    private sealed record VerifiedDrogonFilter(NativeDocument Doc, string Name, int Verify, Dictionary<string, int> Keys);
    private sealed record DrogonDecoder(NativeDocument Doc, string Name, int Function);
    private sealed record DrogonHandlerRoute(DrogonRegistration Route, NativeHttpRoute Context, string[] PrincipalKeys);

    internal static void LinkDrogonRoutes(NativeDocument?[] documents)
    {
        var cpp = documents.OfType<NativeDocument>().Where(doc => doc.SyntaxLanguage == AstGrep.Language.Cpp).ToArray();
        var routes = cpp.SelectMany(doc => doc.DrogonRegistrations()).ToArray();
        if (routes.Length == 0) return;
        var decoders = cpp.SelectMany(doc => doc.DrogonDecoderDefinitions()).GroupBy(d => d.Name, StringComparer.Ordinal)
            .Where(g => g.Count() == 1).Select(g => g.First()).Where(d => d.Doc.ReturnsVerifiedJwt(d.Function))
            .Select(d => d.Name).ToHashSet(StringComparer.Ordinal);
        var filters = cpp.SelectMany(doc => doc.DrogonFilters(decoders)).ToLookup(filter => filter.Name, StringComparer.Ordinal);
        var byHandler = routes.Select(route => route.Doc.EmitDrogonRoute(route, filters))
            .ToLookup(route => route.Route.Handler, StringComparer.Ordinal);
        foreach (var doc in cpp)
            doc.CollectDrogonResources(byHandler);
    }

    private IEnumerable<DrogonRegistration> DrogonRegistrations()
    {
        if (!HasText("ADD_METHOD_TO"u8) && !HasText("METHOD_ADD"u8)) yield break;
        foreach (int node in Within(0, "call_expression"))
        {
            var call = Site(node);
            if (call.Name is not ("ADD_METHOD_TO" or "METHOD_ADD") || call.Args.Length < 3 ||
                Kind(call.Arg(0)) != "qualified_identifier" || !Applicable(node) ||
                Literals.Evaluate(call.Arg(1)).Value is not StringLiteral { Value: var path }) continue;
            string handler = Names.QualifiedName(node, Text(call.Arg(0)));
            if (!handler.Split("::").All(NativeCallIndex.Identifier)) continue;
            string[] filters = call.Args.Skip(2).Select(n => Literals.Evaluate(n).Value).OfType<StringLiteral>()
                .Select(s => s.Value).ToArray();
            int count = path.Count(c => c == '{');
            foreach (int arg in call.Args.Skip(2))
            {
                string method = Text(arg);
                int scope = method.LastIndexOf("::", StringComparison.Ordinal);
                if (scope >= 0) method = method[(scope + 2)..];
                if (method is not ("Get" or "Post" or "Put" or "Patch" or "Delete" or "Head" or "Options")) continue;
                yield return new(this, call, handler, method.ToUpperInvariant(), path, filters, count);
                break;
            }
        }
    }

    private string QualifiedDefinition(int function)
    {
        int declarator = Field(Field(function, "declarator"), "declarator");
        if (Kind(declarator) == "qualified_identifier") return Names.QualifiedName(function, Text(declarator));
        if (Kind(declarator) != "identifier") return "";
        int owner = tree.Ancestors(function).FirstOrDefault(n => Kind(n) is "class_specifier" or "struct_specifier", -1);
        int type = Field(owner, "name");
        return type < 0 ? "" : Names.QualifiedName(owner, Text(type)) + "::" + Text(declarator);
    }

    private DrogonHandlerRoute EmitDrogonRoute(DrogonRegistration route, ILookup<string, VerifiedDrogonFilter> filters)
    {
        var verified = route.Filters.Select(f => filters[f.TrimStart(':')].Take(2).ToArray())
            .Where(matches => matches.Length == 1).Select(matches => matches[0]).ToArray();
        bool authenticated = verified.Length > 0 && Available(route.Call.Node).State == "always";
        var context = new NativeHttpRoute(route.Method, route.Path, authenticated ? "authenticated" : "unknown", route.Filters);
        var entry = DrogonEvidence(route.Call.Node, "cpp-drogon-http-entrypoint", "entrypoint", "http_request_handling",
            RouteAuthCwe, [context], [("route", route.Call.Node), ("handler", route.Call.Arg(0))]);
        if (route.ParameterCount > 0 || route.Filters.Length > 0 || route.Method is "PUT" or "PATCH" or "DELETE")
        {
            var requirement = DrogonEvidence(route.Call.Node, "cpp-drogon-route-authentication-requirement", "sensitive_operation",
                "authentication", RouteAuthCwe, [context], [("route", route.Call.Node)], [entry.Id]);
            CallEvidence? proof = null;
            if (authenticated)
            {
                var filter = verified[0];
                proof = filter.Doc.DrogonEvidence(filter.Verify, "cpp-drogon-verified-token-filter", "guard", "authentication",
                    RouteAuthCwe, [context], [("verification", filter.Verify)], [requirement.Id]);
                foreach (var summary in verified)
                    foreach (int claim in summary.Keys.Values)
                        summary.Doc.DrogonEvidence(claim, "cpp-drogon-authenticated-principal", "source", "authentication",
                            RouteOwnerCwe, [context], [("principal", claim)]);
            }
            Relationship(entry, requirement, RouteAuthCwe, DrogonEngine, "route_authentication_filter_not_proven_to_verify_token",
                proof, keySuffix: "\0CWE-306", depth: 1);
        }
        return new(route, context, authenticated ? verified.SelectMany(f => f.Keys.Keys).Distinct(StringComparer.Ordinal).ToArray() : []);
    }

    private void CollectDrogonResources(ILookup<string, DrogonHandlerRoute> routes)
    {
        if (!HasText("HttpRequestPtr"u8)) return;
        foreach (var (function, sites) in Scopes())
        {
            var attached = routes[QualifiedDefinition(function)].ToArray();
            if (attached.Length == 0) continue;
            int[] parameters = FunctionParameters(function);
            int request = DrogonParameter(parameters, "HttpRequestPtr"u8);
            if (request < 0) continue;
            var context = attached.Select(r => r.Context).ToArray();
            var sourced = parameters.Where(p => !Flag(p, "HttpRequestPtr"u8) && !Flag(p, "HttpResponsePtr"u8) &&
                !Flag(p, "std::function"u8) && !Flag(p, "Callback"u8)).Take(attached.Max(r => r.Route.ParameterCount))
                .Select(p => DeclaratorNode(Field(p, "declarator"))).Where(p => p >= 0).ToDictionary(p => p, p =>
                    DrogonEvidence(p, "cpp-drogon-request-parameter", "source", "external_input", RouteOwnerCwe, context, [("parameter", p)]));
            if (sourced.Count == 0) continue;
            var principalKeys = attached[0].PrincipalKeys.ToHashSet(StringComparer.Ordinal);
            foreach (var route in attached.Skip(1)) principalKeys.IntersectWith(route.PrincipalKeys);
            foreach (var call in sites.Calls)
            {
                if (!Member(call, out _, out string method) || method is not ("findByPrimaryKey" or "findFutureByPrimaryKey" or "deleteBy") ||
                    call.Args.Length == 0 || !Applicable(call.Node)) continue;
                int filter = Unwrap(call.Arg(0));
                int selected = DrogonSelectedKey(filter, method);
                int param = sourced.Keys.FirstOrDefault(p => SameLocal(p, selected) && Unchanged(sites, selected, p, call.Node), -1);
                if (param < 0) continue;
                int guard = FindDrogonOwnerGuard(function, sites, request, selected, call.Node, principalKeys);
                var validation = guard < 0 ? null : DrogonEvidence(guard, "cpp-drogon-principal-resource-guard", "validation",
                    "authorization", RouteOwnerCwe, context, [("guard", guard)], [sourced[param].Id]);
                var sink = DrogonEvidence(call.Node, "cpp-drogon-orm-resource-access", "sink", "resource_access", RouteOwnerCwe,
                    context, [("filter", filter), ("resource_key", selected)],
                    validation == null ? [sourced[param].Id] : [sourced[param].Id, validation.Id],
                    validation == null ? null : new("owner_scoped", "authenticated principal is compared with the exact selected resource key"));
                if (validation == null)
                    Relationship(sourced[param], sink, RouteOwnerCwe, DrogonEngine, "authenticated_owner_check_on_selected_resource_not_proven",
                        keySuffix: "\0CWE-639", depth: 1);
            }
        }
    }

    private int DrogonSelectedKey(int filter, string method)
    {
        if (method != "deleteBy") return filter;
        if (Kind(filter) != "call_expression") return -1;
        var criteria = Site(filter);
        return criteria.Name is "Criteria" or "drogon::orm::Criteria" && criteria.Args is [var column, var comparison, var key] &&
            (Flag(column, "_id"u8) || Flag(column, "id"u8)) && Text(comparison).Split("::")[^1] == "EQ" ? Unwrap(key) : -1;
    }

    private int FindDrogonOwnerGuard(int function, FunctionSites sites, int request, int selected, int operation, HashSet<string> principalKeys)
    {
        if (principalKeys.Count == 0) return -1;
        foreach (int branch in Within(function, "if_statement"))
        {
            if (branch >= operation) break;
            if (!RejectGuard(branch, operation) || !Unchanged(sites, selected, branch, operation) ||
                !NoCallCanChange(sites, selected, branch, operation)) continue;
            int test = Unwrap(Field(branch, "condition"));
            if (!Is(Field(test, "operator"), "!="u8)) continue;
            int left = Unwrap(Field(test, "left")), right = Unwrap(Field(test, "right"));
            if (!SameLocal(left, selected)) (left, right) = (right, left);
            if (!SameLocal(left, selected)) continue;
            int declaration = LocalInitializer(sites, right);
            int origin = Field(declaration, "value");
            if (Kind(origin) != "call_expression" || !Dominates(origin, branch)) continue;
            var get = Site(origin);
            if (Member(get, out int receiver, out string method) && method.StartsWith("get<", StringComparison.Ordinal) &&
                DrogonAttributes(receiver, request) && get.Args is [var key] &&
                Literals.Evaluate(key).Value is StringLiteral { Value: var name } && principalKeys.Contains(name)) return branch;
        }
        return -1;
    }

    private CallEvidence DrogonEvidence(int node, string rule, string kind, string capability, string[] cwes, NativeHttpRoute[] routes,
        (string Role, int Node)[] operands, string[]? related = null, ResourcePolicy? policy = null)
    {
        var captures = operands.ToDictionary(pair => pair.Role, pair => Match(pair.Node), StringComparer.Ordinal);
        var facts = operands.ToDictionary(pair => pair.Role, pair => Literals.Evaluate(pair.Node), StringComparer.Ordinal);
        return Record(Make(node, rule, kind, capability, cwes, ["cpp", "drogon"], DrogonEngine, captures, facts, related: related)
            with { HttpRoutes = routes, Policy = policy });
    }
}
