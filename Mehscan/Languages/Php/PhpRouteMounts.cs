namespace Mehscan;

internal sealed partial class PhpDocument
{
    private const string LaravelRouteProvider = "illuminate\\foundation\\support\\providers\\routeserviceprovider";

    internal void IndexRouteMounts()
    {
        if (Path.StartsWith("routes/", StringComparison.Ordinal) || System.IO.Path.GetFileName(Path) == "routes.php")
        {
            int remaining = 128;
            ReadRouteMounts(0, PhpRouteSettings.Empty, -1, depth: 8, ref remaining);
        }
        foreach (var (_, type, function) in Symbols)
        {
            if (function || !ExtendsFramework(type, LaravelRouteProvider) || ProviderMethods(type, "boot") is not [var boot] || !Valid(boot)) continue;
            int remaining = 128;
            ReadRouteMounts(Field(boot, "body"), PhpRouteSettings.Empty, type, depth: 8, ref remaining);
        }
        if (Path != "bootstrap/app.php") return;
        foreach (int call in calls)
        {
            if (Kind(call) != "member_call_expression" || FieldText(call, "name") != "withRouting" ||
                !ConfiguredApplication(Field(call, "object")) || !Valid(call) || Scope(call) != 0 || tree.Ancestors(call).Any(node => Kind(node) is "if_statement" or "try_statement")) continue;
            var arguments = Children(Field(call, "arguments")).ToArray();
            int apiPrefix = arguments.FirstOrDefault(arg => FieldText(arg, "name") == "apiPrefix", -1);
            string? prefix = apiPrefix < 0 ? "api" : StringValue(Children(apiPrefix).LastOrDefault(-1));
            if (arguments.Any(arg => FieldText(arg, "name") == "using")) continue;
            foreach (int arg in arguments)
            {
                string group = FieldText(arg, "name");
                if (group is not ("web" or "api")) continue;
                foreach (string file in RouteFiles(Children(arg).LastOrDefault(-1)))
                    project.AddRouteMount(file, Path, new(group == "api" ? prefix ?? "" : "", [group], [], group == "api" && prefix == null, [new(this, arg)]));
            }
        }
    }

    private int[] ProviderMethods(int type, string method) => Children(Field(type, "body"))
        .Where(node => Kind(node) == "method_declaration" && FieldText(node, "name").Equals(method, StringComparison.OrdinalIgnoreCase))
        .Take(2).ToArray();

    private void ReadRouteMounts(int body, PhpRouteSettings settings, int provider, int depth, ref int remaining)
    {
        if (depth == 0 || remaining <= 0) return;
        foreach (int statement in Children(body))
        {
            if (Kind(statement) != "expression_statement") continue;
            int site = First(statement);
            if (--remaining < 0) return;
            if (!Valid(site)) continue;
            if (Kind(site) is ("include_expression" or "include_once_expression" or "require_expression" or "require_once_expression") &&
                RouteInclude(First(site)) is {} path)
            {
                project.AddRouteMount(path, Path, settings.Then(new("", [], [], false, [new(this, site)])));
            }
            else if (RouteGroup(site, out int closure, out var group))
                ReadRouteMounts(Field(closure, "body"), settings.Then(group), provider, depth - 1, ref remaining);
            else if (FieldText(site, "name").Equals("group", StringComparison.OrdinalIgnoreCase) &&
                Arguments(site) is { Length: 1 or 2 } groupArgs && RouteChain(site) is {} groupChain)
            {
                var fileGroup = settings.Then(ChainSettings(groupChain));
                if (groupArgs.Length == 2) fileGroup = fileGroup.Then(GroupSettings(groupArgs[0]));
                foreach (string file in RouteFiles(groupArgs[^1]))
                    project.AddRouteMount(file, Path, fileGroup.Then(new("", [], [], false, [new(this, site)])));
            }
            else if (provider >= 0 && Kind(site) == "member_call_expression" && FieldText(site, "object") == "$this" &&
                Arguments(site) is {} arguments)
            {
                string method = FieldText(site, "name");
                if (method == "routes" && arguments is [var callback] && Kind(callback) == "anonymous_function" &&
                    ProviderMethods(provider, "routes").Length == 0 && OwnedMethod(ClassName(provider), "routes", ancestors: 6) == null)
                    ReadRouteMounts(Field(callback, "body"), settings, provider, depth - 1, ref remaining);
                else if (arguments is [] && ProviderMethods(provider, method) is [var helper] && Valid(helper))
                    ReadRouteMounts(Field(helper, "body"), settings, provider, depth - 1, ref remaining);
            }
        }
    }

    private IEnumerable<string> RouteFiles(int expression)
    {
        expression = Unwrap(expression);
        if (Kind(expression) != "array_creation_expression")
        {
            if (RouteInclude(expression) is {} path) yield return path;
            yield break;
        }
        foreach (int entry in Children(expression).Take(16))
            if (Kind(entry) == "array_element_initializer" && Children(entry).ToArray() is [var item] && RouteInclude(item) is {} path)
                yield return path;
    }

    private string? RouteInclude(int expression)
    {
        string? path = IncludeTarget(expression);
        if (path != null) return IsRouteIncludePath(path) ? path : null;
        int call = Unwrap(expression);
        int function = Field(call, "function");
        if (Kind(call) != "function_call_expression" || Arguments(call) is not [var target] || StringValue(target) is not {} literal ||
            Resolve(function, true) != "base_path") return null;
        return IsRouteIncludePath(literal) ? literal : null;
    }

    private static bool IsRouteIncludePath(string path) =>
        (path.StartsWith("routes/", StringComparison.Ordinal) || path == "routes.php") &&
        path.EndsWith(".php", StringComparison.Ordinal) && path.Split('/').All(segment => segment is not ("" or "." or ".."));
}
