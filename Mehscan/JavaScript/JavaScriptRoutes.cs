namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    internal sealed record Registration(string Module, string Handler, JavaScriptRoute Route);
    internal IEnumerable<(string, string)> RouteWrappers()
    {
        for (int i = 1; i < tree.Count; i++)
        {
            if (Kind(i) != "arrow_function" || !tree.Ancestors(i).Take(3).Any(n => Kind(n) == "export_statement") ||
                Kind(Field(i, "body")) != "arrow_function" || Parameters(i) is not [int handler]) continue;
            int callback = Field(i, "body");
            var forwarded = Parameters(callback).Select(Text).ToArray();
            if (forwarded.Length is >= 2 and <= 3 && BodyNodes(callback).Any(n => Kind(n) == "call_expression" && Text(Callee(n)) == Text(handler) &&
                Children(Field(n, "arguments")).Select(Text).SequenceEqual(forwarded))) yield return (ModuleKey(path), FunctionName(i));
        }
    }

    internal IEnumerable<Registration> RouteRegistrations(JavaScriptImports imports, HashSet<(string, string)> wrappers)
    {
        foreach (int c in calls)
        {
            string fn = Member(Callee(c));
            if (!fn.StartsWith("app.", StringComparison.Ordinal) || !Verb(fn[4..].ToUpperInvariant())) continue;
            var args = Children(Field(c, "arguments")).ToArray();
            if (args.Length < 2 || QuotedRoute(args[0]) is not {} route) continue;
            if (Kind(args[^1]) == "member_expression" && ValueBinding(Field(args[^1], "object")) is {} b &&
                Kind(b.Value) == "new_expression" && Lookup(Member(Callee(b.Value)), b.Value)?.Target is {} module && module.StartsWith('.'))
            {
                string[] middleware = args.Skip(1).SkipLast(1).Select(a => Member(Kind(a) == "call_expression" ? Callee(a) : a)).Where(g => g.Length > 0).ToArray();
                foreach (string p in imports.Candidates(path, module))
                    yield return new(ModuleKey(p), Text(Field(args[^1], "property")), new(fn[4..].ToUpperInvariant(), route, Guards: middleware.Length == 0 ? null : middleware));
            }
            if (Kind(args[^1]) != "call_expression") continue;
            int wrapper = args[^1], handler = Children(Field(wrapper, "arguments")).FirstOrDefault(-1);
            if (Member(Callee(wrapper)) is not ("utils.asyncHandler" or "asyncHandler") &&
                !Bindings(Callee(wrapper)).Any(k => wrappers.Contains(k))) continue;
            if (Kind(handler) == "call_expression") handler = Callee(handler);
            string[] guards = args.Skip(1).SkipLast(1).Where(i => Kind(i) == "call_expression").Select(i => Member(Callee(i))).Where(g => g.Length > 0).Distinct().ToArray();
            foreach (var (handlerModule, export) in Bindings(handler)) yield return new(handlerModule, export, new(fn[4..].ToUpperInvariant(), route, Guards: guards.Length > 0 ? guards : null));
        }
        IEnumerable<(string, string)> Bindings(int n)
        {
            string? full = Resolve(Member(n), n).Name;
            string? module = moduleNames.Where(m => full?.StartsWith(m + ".", StringComparison.Ordinal) == true).MaxBy(m => m.Length);
            if (module == null) yield break;
            foreach (string p in imports.Candidates(path, module)) yield return (ModuleKey(p), full![(module.Length + 1)..]);
        }
    }

    internal void ApplyRoutes(ILookup<string, Registration> all)
    {
        var routes = all[ModuleKey(path)].ToLookup(r => r.Handler);
        foreach (var (key, old) in observations.ToArray())
        {
            var attached = old.EnclosingSymbol == null ? [] : routes[old.EnclosingSymbol].Select(r => r.Route).Distinct().ToArray();
            if (attached.Length == 0 && all.Contains(ModuleKey(path)))
            {
                int method = tree.Ancestors(key.Node).FirstOrDefault(i => Function(Kind(i)) && Kind(tree[i].Parent) == "assignment_expression" &&
                    Member(Field(tree[i].Parent, "left")).StartsWith("this.", StringComparison.Ordinal), -1);
                if (method >= 0) attached = routes[Member(Field(tree[method].Parent, "left"))[5..]].Select(r => r.Route).Distinct().ToArray();
            }
            var context = old.Context;
            if (attached.Length > 0 && context.HttpRoutes == null) context = context with { HttpRoutes = attached };
            if (old.RuleId.EndsWith("-sequelize-resource-access", StringComparison.Ordinal) && operandsBySite[key].TryGetValue("filter", out int filter))
            {
                var fields = SelectorProperties(filter);
                if (fields?.Any(p => p.Key.Replace("_", "").ToLowerInvariant() is ("ownerid" or "tenantid" or "userid" or "accountid") &&
                    AuthenticatedOrigin(p.Value)) == true)
                    context = context with { ResourcePolicy = new("owner_scoped", "owner_or_tenant_filter_value_traces_to_authenticated_identity") };
                else if (attached.Any(IsCatalog)) context = context with { ResourcePolicy = new("public_catalog", "paired_read_only_collection_and_item_routes") };
            }
            if (context != old.Context) observations[key] = old with { Context = context };

            bool AuthenticatedOrigin(int value)
            {
                for (int depth = 0; depth < 4; depth++)
                {
                    string member = Member(value);
                    if (member.StartsWith("req.user.", StringComparison.Ordinal) || member.StartsWith("request.user.", StringComparison.Ordinal)) return true;
                    if (Kind(value) != "identifier" || ValueBinding(value) is not {} binding) break;
                    value = binding.Value;
                }
                return false;
            }
            bool IsCatalog(JavaScriptRoute route)
            {
                if (route.Method != "GET" || route.Guards != null || !route.Path.EndsWith("/:id", StringComparison.Ordinal) || old.Captures?.GetValueOrDefault("model")?.Text is not {} model) return false;
                var collections = all[ModuleKey(path)].Where(r => r.Route.Method == "GET" && r.Route.Path == route.Path[..^4] && r.Route.Guards == null);
                return collections.Any(reg => calls.Any(n => Enclosing(n) == reg.Handler && Member(Callee(n)) == model + ".findAll") &&
                    !calls.Any(n => (Enclosing(n) == reg.Handler || Enclosing(n) == old.EnclosingSymbol) && Member(Callee(n)).StartsWith(model + ".", StringComparison.Ordinal) &&
                        Text(Field(Callee(n), "property")) is ("update" or "create" or "save" or "destroy" or "upsert")));
            }
        }
    }
}
