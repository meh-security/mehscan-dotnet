namespace Mehscan;

internal sealed partial class PhpDocument
{
    private const string LaravelKernel = "illuminate\\foundation\\http\\kernel";
    private const string LaravelApplication = "illuminate\\foundation\\application";
    private const string LaravelMiddlewareConfiguration = "illuminate\\foundation\\configuration\\middleware";
    private const string Authenticate = "illuminate\\auth\\middleware\\authenticate";
    private const string Authorize = "illuminate\\auth\\middleware\\authorize";

    internal sealed class MiddlewareIndex
    {
        internal readonly Dictionary<string, (string? Type, Reference Site)> Aliases = new(StringComparer.Ordinal);
        internal readonly Dictionary<string, (string[] Members, Reference[] Sites, bool Complete)> Groups = new(StringComparer.Ordinal);
        internal bool AliasesUnresolved;

        private sealed record Entry(string Name, string Type, string Arguments, Reference? Alias);

        internal (string Access, string[] Guards, OperandFact[] Facts) Resolve(PhpProject project, PhpRouteSettings settings)
        {
            bool unresolved = settings.Unresolved;
            var facts = new List<OperandFact>();
            var references = new HashSet<Reference>();
            void Cite(Reference site, string value, string role)
            {
                if (references.Add(site))
                    facts.Add(new(role, "semantic_definition", site.Document.Locate(site.Node), value, ["middleware_execution", "authorization_policy"]));
            }
            foreach (var source in settings.Sources)
                Cite(source, settings.Unresolved ? "route configuration has an unresolved expression" : "route or group configuration", RouteSettingsRole);

            var excluded = new HashSet<string>(settings.Exclusions, StringComparer.Ordinal);
            var removed = new List<Entry>();
            foreach (string name in settings.Exclusions) Expand(name, removed, exclude: true, 8);
            var applicable = new List<Entry>();
            foreach (string name in settings.Middleware) Expand(name, applicable, exclude: false, 8);
            string access = "unknown";
            List<string> guards = [];
            foreach (var item in applicable.DistinctBy(row => (row.Type, row.Arguments)))
            {
                if (removed.Any(row => item.Type == row.Type && (row.Arguments.Length == 0 || row.Arguments == item.Arguments))) continue;
                if (item.Alias is {} definition)
                {
                    Cite(definition, item.Name + " resolves to " + item.Type, MiddlewareDefinitionRole);
                    if (project.Declaration(item.Type, false) is {} declared &&
                        declared.Document.OwnedMethod(item.Type, "handle", ancestors: 6) is {} handler)
                        Cite(handler, item.Name + " middleware handle", MiddlewareDefinitionRole);
                }
                if (unresolved || project.Declared(item.Type, false)) continue;
                if (item.Type == Authenticate)
                {
                    if (access == "unknown") access = "authenticated";
                    guards.Add(item.Name);
                }
                if (item.Type == Authorize && item.Arguments.Length > 0)
                {
                    access = "role_restricted";
                    guards.Add(item.Name);
                }
            }
            return (access, [.. guards], [.. facts]);

            void Expand(string name, List<Entry> output, bool exclude, int depth)
            {
                if (!exclude && excluded.Contains(name)) return;
                if (depth == 0) { unresolved = true; return; }
                int split = name.IndexOf(':');
                string shortName = split < 0 ? name : name[..split];
                if (split < 0 && Groups.TryGetValue(shortName, out var group))
                {
                    foreach (var site in group.Sites)
                        Cite(site, shortName + (exclude ? " excluded middleware group" : " middleware group"), MiddlewareDefinitionRole);
                    if (!group.Complete) unresolved = true;
                    foreach (string member in group.Members) Expand(member, output, exclude, depth - 1);
                    return;
                }
                string parameters = split < 0 ? "" : name[(split + 1)..];
                if (Aliases.TryGetValue(shortName, out var alias))
                {
                    if (alias.Type == null) { unresolved = true; return; }
                    if (AliasesUnresolved) unresolved = true;
                    output.Add(new(name, alias.Type, parameters, alias.Site));
                    return;
                }
                string type = shortName switch
                {
                    "auth" when !AliasesUnresolved => Authenticate,
                    "can" when !AliasesUnresolved => Authorize,
                    _ => shortName.TrimStart('\\').ToLowerInvariant()
                };
                output.Add(new(name, type, parameters, null));
            }
        }
    }

    internal void IndexMiddleware()
    {
        var index = project.Middleware;
        foreach (var (_, type, function) in Symbols)
        {
            if (function || !ExtendsFramework(type, LaravelKernel)) continue;
            foreach (int statement in Children(Field(type, "body")))
            foreach (int property in Children(statement))
            {
                if (Kind(property) != "property_element") continue;
                string name = FieldText(property, "name");
                int value = Field(property, "default_value");
                if (name is "$middlewareAliases" or "$routeMiddleware") IndexMiddlewareAliases(value);
                if (name == "$middlewareGroups")
                    foreach (var (key, members, site) in MiddlewareMap(value))
                        AddMiddlewareGroup(key, members, site);
            }
        }
        if (Path != "bootstrap/app.php") return;
        foreach (int call in calls)
        {
            if (Kind(call) != "member_call_expression" || FieldText(call, "name") != "withMiddleware" ||
                !ConfiguredApplication(Field(call, "object")) || Arguments(call) is not [var closure] || Kind(closure) != "anonymous_function" ||
                Children(Field(closure, "parameters")).ToArray() is not [var parameter] ||
                Resolve(Field(parameter, "type"), false, true) != LaravelMiddlewareConfiguration) continue;
            foreach (int node in calls.Where(candidate => Scope(candidate) == closure && Kind(candidate) == "member_call_expression"))
            {
                int receiver = Field(node, "object");
                if (Kind(receiver) != "variable_name" || Text(receiver) != FieldText(parameter, "name") || LastWrite(receiver, node).Found) continue;
                string method = FieldText(node, "name");
                if (method is not ("alias" or "group" or "web" or "api" or "prependToGroup" or "appendToGroup" or "removeFromGroup" or "replaceInGroup")) continue;
                if (Parent(Parent(node)) != Field(closure, "body") || Kind(Parent(node)) != "expression_statement")
                {
                    if (method == "alias") index.AliasesUnresolved = true;
                    else InvalidateMiddlewareGroups(node);
                    continue;
                }
                if (method == "alias")
                {
                    if (Arguments(node) is [var aliases]) IndexMiddlewareAliases(aliases);
                    else index.AliasesUnresolved = true;
                }
                else if (method is "web" or "api") IndexBootstrapGroup(method, node);
                else if (Arguments(node) is { Length: >= 2 } args && StringValue(args[0]) is {} group)
                {
                    if (method is "group" or "prependToGroup" or "appendToGroup")
                        AddMiddlewareGroup(group, args[1], node, method);
                    else InvalidateMiddlewareGroup(group, node);
                }
                else InvalidateMiddlewareGroups(node);
            }
        }
    }

    private bool ConfiguredApplication(int call)
    {
        for (int depth = 0; depth < 16 && Kind(call) == "member_call_expression"; depth++) call = Field(call, "object");
        return Kind(call) == "scoped_call_expression" && FieldText(call, "name") == "configure" &&
            Resolve(Field(call, "scope"), false) == LaravelApplication;
    }

    private IEnumerable<(string Key, int Value, int Site)> MiddlewareMap(int node)
    {
        if (Kind(Unwrap(node)) != "array_creation_expression") yield break;
        foreach (int item in Children(Unwrap(node)))
            if (Kind(item) == "array_element_initializer" && Children(item).ToArray() is [var name, var value] && StringValue(name) is {} key)
                yield return (key, value, item);
    }

    private void IndexMiddlewareAliases(int value)
    {
        var index = project.Middleware;
        var entries = MiddlewareMap(value).ToArray();
        if (Kind(Unwrap(value)) != "array_creation_expression" || entries.Length != Children(Unwrap(value)).Count())
            index.AliasesUnresolved = true;
        foreach (var (name, type, site) in entries)
        {
            string? canonical = MiddlewareName(type)?.TrimStart('\\').ToLowerInvariant();
            if (!index.Aliases.TryAdd(name, (canonical, new(this, site))) && index.Aliases[name].Type != canonical)
                index.Aliases[name] = (null, new(this, site));
        }
    }

    private void AddMiddlewareGroup(string name, int value, int site, string mode = "group")
    {
        string[] members = MiddlewareNames(value, out bool complete);
        var groups = project.Middleware.Groups;
        Reference[] sites = [new(this, site)];
        if (groups.TryGetValue(name, out var existing))
        {
            sites = [.. existing.Sites, .. sites];
            if (mode == "group") complete &= existing.Complete && existing.Members.SequenceEqual(members);
            else
            {
                members = mode == "prependToGroup" ? [.. members, .. existing.Members] : [.. existing.Members, .. members];
                complete &= existing.Complete;
            }
        }
        groups[name] = (members, sites, complete);
    }

    private void InvalidateMiddlewareGroup(string group, int node)
    {
        var current = project.Middleware.Groups.GetValueOrDefault(group);
        project.Middleware.Groups[group] = (current.Members ?? [], [.. current.Sites ?? [], new(this, node)], false);
    }

    private void InvalidateMiddlewareGroups(int node)
    {
        foreach (string name in project.Middleware.Groups.Keys.Concat(["api", "web"]).Distinct().ToArray())
            InvalidateMiddlewareGroup(name, node);
    }

    private void IndexBootstrapGroup(string group, int call)
    {
        foreach (int arg in Children(Field(call, "arguments")))
        {
            string name = FieldText(arg, "name");
            int value = Children(arg).LastOrDefault(-1);
            if (name is "append" or "prepend") AddMiddlewareGroup(group, value, arg,
                name == "append" ? "appendToGroup" : "prependToGroup");
            else if (name is "remove" or "replace")
            {
                // Match affected middleware before trusting an addition to this group.
                var current = project.Middleware.Groups.GetValueOrDefault(group);
                if (current.Members is not { Length: > 0 }) continue;
                var entries = name == "remove" ? MiddlewareNames(value, out _) :
                    [.. Children(Unwrap(value)).Select(item => MiddlewareName(First(item))).OfType<string>()];
                if (entries.Length != Children(Unwrap(value)).Count() || entries.Any(current.Members.Contains))
                    InvalidateMiddlewareGroup(group, arg);
            }
            else InvalidateMiddlewareGroup(group, arg);
        }
    }
}
