namespace Mehscan;

internal sealed partial class RustProject
{
    internal bool RocketMacros(RustDocument document) =>
        physical.TryGetValue(document, out var roots) && roots.Count == 1 &&
        modules.TryGetValue(new(roots[0].Target, ""), out var sites) && sites is [var root] && root.Document.UsesRocketMacros;
}

internal sealed partial class RustDocument
{
    private readonly Dictionary<int, List<int>> functionAttributes = [];
    private int rocketMacroImport = -1;
    internal bool UsesRocketMacros => rocketMacroImport >= 0 && Available(rocketMacroImport).State == "always";

    private void IndexFrameworkAttributes(int target, int attribute, string name, int arguments)
    {
        if (Kind(target) == "extern_crate_declaration" && name == "macro_use" && Named(target, "name") == "rocket" &&
            Scope(target) == 0)
            rocketMacroImport = target;
        if (Kind(target) == "function_item" && arguments >= 0 && RouteVerb(LastSegment(name)))
        {
            if (!functionAttributes.TryGetValue(target, out var attributes)) functionAttributes.Add(target, attributes = []);
            attributes.Add(attribute);
        }
    }

    private static bool RouteVerb(string name) => name is "get" or "post" or "put" or "patch" or "delete" or "head" or "options";

    private string? RocketRoute(int function)
    {
        if (!functionAttributes.TryGetValue(function, out var attributes)) return null;
        foreach (int attribute in attributes)
        {
            string name = Text(Children(attribute).FirstOrDefault(-1));
            string canonical = Canonical(attribute, name);
            if (!canonical.StartsWith("rocket::", StringComparison.Ordinal) &&
                (!RouteVerb(canonical) || !project.RocketMacros(this))) continue;
            int arguments = Field(attribute, "arguments");
            if (String(Children(arguments).FirstOrDefault(-1)) is {} route && route.StartsWith('/')) return route;
        }
        return null;
    }

    private static bool RouteBinds(string route, string name) =>
        name.Length > 0 && (route.Contains($"<{name}>", StringComparison.Ordinal) ||
            route.Contains($"<{name}..>", StringComparison.Ordinal));

    private static string? RocketExtractor(string type) => type switch
    {
        "rocket::serde::json::Json" => "json",
        "rocket::form::Form" => "form",
        _ => null
    };

    private void AddRocketInput(int node, string role) =>
        Synthetic(node, "rust-rocket-request-extractor", "source", "http_request_data", Operands(("parameter", node)),
            ["CWE-20"], ["http", "request", "rocket", role]);
}
