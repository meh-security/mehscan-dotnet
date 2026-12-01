namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private JavaProject javaTypes = JavaProject.Empty;
    private ILookup<string, KotlinParent>? kotlinParents;
    private readonly Dictionary<int, Location[]> inheritedMethods = [];

    internal sealed record KotlinParent(string Type, string Parent, Location Declaration, string[] Methods, bool Closed);

    internal IEnumerable<KotlinParent> InheritanceDeclarations()
    {
        foreach (int declaration in Named(0).Where(n => Kind(n) == "class_declaration" && Valid(n)))
        {
            int modifiers = Child(declaration, "modifiers");
            if (tree.Children(declaration).Any(n => Text(n) == "interface") ||
                Named(modifiers).Any(n => Text(n) is "expect" or "annotation" or "value")) continue;
            int[] bases = Named(declaration).Where(n => Kind(n) == "delegation_specifier").ToArray();
            if (bases.Any(n => Child(n, "explicit_delegation") >= 0) ||
                bases.Select(n => Child(n, "constructor_invocation")).Where(n => n >= 0).ToArray() is not [var constructor]) continue;
            int parentType = Child(constructor, "user_type");
            if (ProjectTypeName(Text(parentType), parentType) is not {} parent) continue;
            string name = Text(Child(declaration, "type_identifier"));
            if (name.Length == 0) continue;
            string[] methods = Named(Child(declaration, "class_body")).Where(n => Kind(n) == "function_declaration")
                .Select(n => Text(Child(n, "simple_identifier"))).ToArray();
            bool closed = !Named(modifiers).Any(n => Kind(n) == "annotation" || Text(n) is "open" or "abstract" or "sealed");
            yield return new(Qualified(Package, name), parent, Locate(parentType), methods, closed);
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
        int origin = LocalOrigin(receiver);
        var possible = ConstructedChoices(origin, owner, 0);
        var declarations = new List<Location>();
        if (possible is { Length: > 0 })
        {
            foreach (string candidate in possible.Distinct(StringComparer.Ordinal))
                if (!Follow(candidate, requireFinal: false)) return false;
        }
        else if (ReceiverProjectType(receiver) is not {} type || !Follow(type, requireFinal: true)) return false;
        if (declarations.Count == 0)
        {
            if (possible == null) return false;
            declarations.Add(Locate(origin));
        }
        inheritedMethods.TryAdd(site, declarations.Distinct().ToArray());
        return true;

        bool Follow(string type, bool requireFinal)
        {
            for (int depth = 0; depth < MaxDepth; depth++)
            {
                var identity = PackageAndType(type);
                bool kotlin = projectTypes.Contains(identity), java = javaTypes.ContainsType(identity.Package, identity.Name);
                if (type == owner) return !kotlin && !java;
                if (kotlin && java) return false;
                if (kotlin && kotlinParents?[type].Take(2).ToArray() is [var child] &&
                    (!requireFinal || child.Closed) && !child.Methods.Contains(method))
                {
                    declarations.Add(child.Declaration);
                    type = child.Parent;
                }
                else if (java && javaTypes.Find(type) is { Interface: false } parent &&
                    (!requireFinal || parent.Document.FinalClass(parent.Node)) &&
                    parent.Document.InheritanceOf(parent.Node, method, out var declaration, out var baseType))
                {
                    declarations.Add(declaration);
                    type = baseType;
                }
                else return false;
                requireFinal = false;
            }
            return false;
        }
    }

    private static (string Package, string Name) PackageAndType(string type)
    {
        int dot = type.LastIndexOf('.');
        return (dot < 0 ? "" : type[..dot], type[(dot + 1)..]);
    }

    private string[]? ConstructedChoices(int value, string expected, int depth)
    {
        if (depth >= 4 || value < 0) return null;
        if (ConstructorType(value) is {} type)
        {
            var identity = PackageAndType(type);
            return type == expected || projectTypes.Contains(identity) || javaTypes.ContainsType(identity.Package, identity.Name) ? [type] : null;
        }
        int[] branches;
        if (Kind(value) == "if_expression")
            branches = [tree.Field(value, "consequence"), tree.Field(value, "alternative")];
        else if (Kind(value) == "when_expression")
        {
            var entries = Named(value).Where(n => Kind(n) == "when_entry").ToArray();
            if (entries.Length is < 2 or > 8 || !tree.Children(entries[^1]).Any(n => Text(n) == "else")) return null;
            branches = entries.Select(n => Child(n, "control_structure_body")).ToArray();
        }
        else return null;
        List<string> possible = [];
        foreach (int branch in branches)
        {
            int expression = Kind(branch) == "control_structure_body" ? Named(branch).FirstOrDefault(-1) : branch;
            if (Kind(expression) == "statements" && Named(expression).Take(2).ToArray() is [var single]) expression = single;
            if (ConstructedChoices(LocalOrigin(expression), expected, depth + 1) is not {} choices || possible.Count + choices.Length > 16)
                return null;
            possible.AddRange(choices);
        }
        return [.. possible];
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
