namespace Mehscan;

internal sealed partial class PhpDocument
{
    private const string SymfonyRequest = "symfony\\component\\httpfoundation\\request";
    private const string SymfonyRoute = "symfony\\component\\routing\\attribute\\route";
    private const string SymfonyRouteAnnotation = "symfony\\component\\routing\\annotation\\route";
    private const string SymfonyGranted = "symfony\\component\\security\\http\\attribute\\isgranted";

    private IEnumerable<(int Site, int[] Args)> Attributes(int declaration, string type, string? legacyType = null)
    {
        int attributes = Field(declaration, "attributes");
        foreach (int group in Children(attributes))
        foreach (int attribute in Children(group))
        {
            if (Kind(attribute) != "attribute" || Resolve(First(attribute), false) is not {} resolved ||
                resolved != type && resolved != legacyType || !Valid(attribute)) continue;
            yield return (attribute, Children(Field(attribute, "parameters")).ToArray());
        }
    }

    private IEnumerable<(int Site, string? Path, string[]? Methods)> SymfonyRoutes(int declaration)
    {
        foreach (var (site, arguments) in Attributes(declaration, SymfonyRoute, SymfonyRouteAnnotation))
        {
            int path = arguments.FirstOrDefault(arg => FieldText(arg, "name") == "path", -1);
            if (path < 0 && arguments is [var first, ..] && Field(first, "name") < 0) path = first;
            int methods = arguments.FirstOrDefault(arg => FieldText(arg, "name") == "methods", -1);
            string[]? verbs = [];
            if (methods >= 0)
            {
                verbs = MiddlewareNames(Children(methods).LastOrDefault(-1), out bool complete);
                if (!complete) verbs = null;
            }
            yield return (site, path < 0 ? "" : StringValue(Children(path).LastOrDefault(-1)), verbs);
        }
    }

    internal void IndexSymfonyRoutes()
    {
        if (source.Bytes.AsSpan().IndexOf("#["u8) < 0) return;
        foreach (var (_, type, function) in Symbols)
        {
            if (function || Kind(type) != "class_declaration") continue;
            var prefixes = SymfonyRoutes(type).Take(8).ToArray();
            if (prefixes.Length == 0) prefixes = [(-1, "", [])];
            foreach (int handler in Children(Field(type, "body")))
            {
                if (Kind(handler) != "method_declaration" || !Valid(handler)) continue;
                var registrations = SymfonyRoutes(handler).Take(16).ToArray();
                if (registrations.Length == 0) continue;
                var roles = Attributes(type, SymfonyGranted).Concat(Attributes(handler, SymfonyGranted)).Take(8)
                    .Select(attribute => (attribute.Site, Role: RoleValue(Children(attribute.Args.FirstOrDefault(-1)).LastOrDefault(-1))))
                    .Where(attribute => attribute.Role is { Length: > 0 }).ToArray();
                string[] guards = [.. roles.Select(attribute => attribute.Role!).Distinct(StringComparer.Ordinal)];
                string access = guards.Any(role => role.StartsWith("ROLE_", StringComparison.Ordinal)) ? "role_restricted" :
                    guards.Any(role => role is "IS_AUTHENTICATED" or "IS_AUTHENTICATED_FULLY" or "IS_AUTHENTICATED_REMEMBERED") ? "authenticated" : "unknown";
                foreach (var (prefixSite, prefix, classVerbs) in prefixes)
                foreach (var (site, local, methodVerbs) in registrations)
                {
                    if (prefix == null || local == null || classVerbs == null || methodVerbs == null) continue;
                    string[] verbs = methodVerbs.Length > 0 ? methodVerbs : classVerbs.Length > 0 ? classVerbs : ["ANY"];
                    var facts = new List<OperandFact> { SymfonyRegistration(site) };
                    if (prefixSite >= 0) facts.Add(SymfonyRegistration(prefixSite));
                    foreach (var (grant, role) in roles)
                        facts.Add(new("route_guard", "semantic_definition", Locate(grant), role!, ["attribute_execution", "voter_policy"]));
                    foreach (string verb in verbs)
                    {
                        string method = verb.ToUpperInvariant();
                        if (method is not ("GET" or "POST" or "PATCH" or "PUT" or "DELETE" or "OPTIONS" or "HEAD" or "ANY")) continue;
                        AddRoute(handler, new(new(method, "/" + PhpRouteSettings.Join(prefix.Trim('/'), local), access, guards), [.. facts]));
                    }
                }
            }
        }
    }

    private OperandFact SymfonyRegistration(int site) => new("route_registration", "semantic_definition", Locate(site),
        "Symfony route attribute", ["attribute_route_import", "firewall_policy"]);

    private string? RoleValue(int value)
    {
        if (StringValue(value) is {} literal) return literal;
        if (Kind(value) != "class_constant_access_expression" || Children(value).ToArray() is not [var owner, var member] ||
            Resolve(owner, false, allowOwned: true) is not {} type || project.Declaration(type, false) is not {} declaration)
            return null;
        string name = Text(member);
        var (doc, node) = declaration;
        foreach (int statement in doc.Children(doc.Field(node, "body")))
        {
            if (doc.Kind(statement) != "const_declaration") continue;
            foreach (int entry in doc.Children(statement))
                if (doc.Kind(entry) == "const_element" && doc.Children(entry).ToArray() is [var key, var assigned] && doc.Text(key) == name)
                    return doc.StringValue(assigned);
        }
        return null;
    }

    private bool SymfonyRequestBag(int operand, int use) => Kind(operand) == "member_access_expression" &&
        FieldText(operand, "name") is "query" or "request" or "attributes" or "cookies" or "headers" or "files" &&
        RouteRequest(Field(operand, "object"), use, 6) && BoundType(Field(operand, "object"), use) == SymfonyRequest;
}
