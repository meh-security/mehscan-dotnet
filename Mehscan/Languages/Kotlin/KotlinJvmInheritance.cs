namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private JavaProject javaTypes = JavaProject.Empty;
    private ILookup<string, KotlinParent>? kotlinParents;
    private readonly Dictionary<int, Location[]> inheritedMethods = [];

    internal sealed record KotlinParent(string Type, string Parent, Location Declaration, string[] Methods);

    internal IEnumerable<KotlinParent> InheritanceDeclarations()
    {
        foreach (int declaration in Named(0).Where(n => Kind(n) == "class_declaration" && Valid(n)))
        {
            if (tree.Children(declaration).Any(n => Text(n) == "interface") ||
                Named(Child(declaration, "modifiers")).Any(n => Kind(n) == "annotation" ||
                    Text(n) is "open" or "abstract" or "sealed" or "expect" or "annotation" or "value")) continue;
            if (Named(declaration).Where(n => Kind(n) == "delegation_specifier").ToArray() is not [var baseType] ||
                Child(baseType, "constructor_invocation") is not (>= 0 and var constructor)) continue;
            int parentType = Child(constructor, "user_type");
            if (ProjectTypeName(Text(parentType), parentType) is not {} parent) continue;
            string name = Text(Child(declaration, "type_identifier"));
            if (name.Length == 0) continue;
            string[] methods = Named(Child(declaration, "class_body")).Where(n => Kind(n) == "function_declaration")
                .Select(n => Text(Child(n, "simple_identifier"))).ToArray();
            yield return new(Qualified(Package, name), parent, Locate(parentType), methods);
        }
    }

    private string? ProjectTypeName(string observed, int site)
    {
        observed = observed.Split('<')[0].TrimEnd('?').Trim();
        if (observed.Length == 0) return null;
        string first = observed.Split('.')[0];
        if (declaredTypes.Any(t => t.Name == first && t.Owner != 0 && Contains(t.Owner, site))) return null;
        if (imports.TryGetValue(first, out var imported)) return imported == null ? null : imported + observed[first.Length..];
        return first.Length != observed.Length ? observed : Qualified(Package, observed);
    }

    private bool InheritedMethod(int site, int receiver, string method, string owner)
    {
        if (owner is not ("org.springframework.jdbc.core.JdbcTemplate" or
            "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate" or "javax.servlet.http.HttpServletRequestWrapper" or
            "jakarta.servlet.http.HttpServletRequestWrapper" or "javax.servlet.http.HttpServletResponseWrapper" or
            "jakarta.servlet.http.HttpServletResponseWrapper" or "com.fasterxml.jackson.databind.ObjectMapper" or
            "java.net.URLConnection" or "java.net.HttpURLConnection" or "javax.net.ssl.HttpsURLConnection"))
            return false;
        if (ReceiverProjectType(receiver) is not {} type) return false;
        int dot = type.LastIndexOf('.');
        string package = dot < 0 ? "" : type[..dot];
        string name = type[(dot + 1)..];
        if (kotlinParents?[type].Take(2).ToArray() is [var child] && !child.Methods.Contains(method) &&
            !javaTypes.ContainsType(package, name))
        {
            if (child.Parent == owner && javaTypes.Find(owner) == null)
            {
                inheritedMethods.TryAdd(site, [child.Declaration]);
                return true;
            }
            if (javaTypes.InheritsMethod(child.Parent, owner, method, requireFinal: false) is {} parents)
            {
                inheritedMethods.TryAdd(site, [child.Declaration, .. parents]);
                return true;
            }
        }
        // A source declaration of the same Kotlin name leaves a mixed-language owner ambiguous.
        if (projectTypes.Contains((package, name))) return false;
        if (javaTypes.InheritsMethod(type, owner, method, requireFinal: true) is not {} declarations) return false;
        inheritedMethods.TryAdd(site, declarations);
        return true;
    }

    private string? ReceiverProjectType(int n)
    {
        if (Lookup(n) is { Annotation: >= 0 } declaration && !Changed(declaration, n))
            return ProjectTypeName(Text(declaration.Annotation), declaration.Declaration);
        return ConstructorType(LocalOrigin(n));
    }

    private string? ConstructorType(int value)
    {
        if (ReadCall(value) == null) return null;
        int callee = Named(value).FirstOrDefault(-1);
        int head = callee;
        while (Receiver(head) is >= 0 and var part) head = part;
        if (Lookup(head) != null || ProjectTypeName(Text(callee), value) is not {} canonical ||
            functions?.ContainsKey(canonical) == true) return null;
        return canonical;
    }
}
