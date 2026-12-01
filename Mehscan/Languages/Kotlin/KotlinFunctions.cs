namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private IReadOnlyDictionary<string, KotlinFunction[]> functions = null!;
    private ILookup<(string Project, string Name), KotlinWebClientBean> webClientBeans = null!;

    internal sealed record KotlinFunction(KotlinDocument Document, int Declaration, int Arity, bool FilePrivate,
        int ReturnType, int[]? ArgumentSlots, Location Location);

    internal void SetProject(IReadOnlySet<(string Package, string Name)> types, IReadOnlyDictionary<string, KotlinFunction[]> definitions,
        ILookup<(string Project, string Name), KotlinWebClientBean> beans, JavaProject java, ILookup<string, KotlinParent> inheritance)
    {
        projectTypes = types;
        functions = definitions;
        webClientBeans = beans;
        javaTypes = java;
        kotlinParents = inheritance;
    }

    internal IEnumerable<(string Name, KotlinFunction Function)> TopLevelFunctions(IReadOnlySet<(string Package, string Name)> types)
    {
        projectTypes = types;
        if (Path.EndsWith(".kts", StringComparison.OrdinalIgnoreCase)) yield break;
        foreach (int declaration in Named(0).Where(n => Kind(n) == "function_declaration"))
        {
            int name = Child(declaration, "simple_identifier");
            if (name < 0) continue;
            int[] slots = Named(Child(declaration, "function_value_parameters")).Where(n => Kind(n) == "parameter").ToArray();
            bool filePrivate = Named(Child(declaration, "modifiers")).Any(n => Kind(n) == "visibility_modifier" && Text(n) == "private");
            bool standard = Valid(declaration) && ExtensionReceiver(declaration) < 0 && Child(declaration, "type_parameters") < 0 &&
                !Named(Child(declaration, "modifiers")).Any(n => Text(n) is "expect" or "external");
            int returnType = standard ? Type(declaration) : -1;
            int[]? transfer = returnType >= 0 && Exact(Text(returnType), "kotlin.String", declaration, type: true)
                ? ReturnSlots(declaration, slots) : null;
            string canonical = Qualified(Package, Text(name));
            yield return (canonical, new(this, declaration, slots.Length, filePrivate, returnType, transfer, Locate(declaration)));
        }
    }

    private KotlinFunction? ResolveFunction(int site, Call call)
    {
        if (functions == null || call.Receiver >= 0 || call.NamedArguments || TrailingLambda(site) >= 0) return null;
        int callee = Named(site).FirstOrDefault(-1);
        if (Lookup(callee) is {} b && (b.Scope != 0 || Kind(b.Declaration) != "function_declaration")) return null;
        string name = call.Method;
        if (Lookup(callee) != null && imports.ContainsKey(name)) return null;
        string? canonical = imports.TryGetValue(name, out var imported) ? imported : Qualified(Package, name);
        if (canonical == null || !functions.TryGetValue(canonical, out var owners)) return null;
        var selected = owners.Where(f => !f.FilePrivate || f.Document == this).ToArray();
        return selected is [var function] && function.Arity == call.Arguments.Length ? function : null;
    }

    private static string Qualified(string package, string name) => package.Length == 0 ? name : package + "." + name;

    private int[]? ReturnSlots(int declaration, int[] parameters)
    {
        int[] names = parameters.Select(p => Child(p, "simple_identifier")).ToArray();
        if (names.Any(n => n < 0) || tree[declaration].End - tree[declaration].Start > 8192) return null;
        var mapped = new HashSet<int>();
        return BindResult(ReturnExpression(declaration), 0) ? mapped.Order().ToArray() : null;

        bool BindResult(int n, int depth)
        {
            if (depth >= MaxDepth || !Valid(n)) return false;
            if (Lookup(n) is {} binding)
            {
                int slot = Array.IndexOf(names, binding.Name);
                if (slot >= 0 && binding.Annotation >= 0 && Exact(Text(binding.Annotation), "kotlin.String", declaration, type: true))
                {
                    mapped.Add(slot);
                    return true;
                }
                int local = ImmutableValue(n);
                return local != n && BindResult(local, depth + 1);
            }
            return Kind(n) switch
            {
                "string_literal" => Named(n).Where(i => Kind(i) is "interpolated_identifier" or "interpolated_expression")
                    .All(i => BindResult(i, depth + 1)),
                "additive_expression" when tree.Children(n).Any(i => Text(i) == "+") => Named(n).All(i => BindResult(i, depth + 1)),
                "interpolated_expression" or "parenthesized_expression" => BindResult(Named(n).FirstOrDefault(-1), depth + 1),
                "integer_literal" or "real_literal" or "character_literal" or "boolean_literal" => true,
                _ => false
            };
        }
    }

    private int ReturnExpression(int declaration)
    {
        int expression = Named(Child(declaration, "function_body")).FirstOrDefault(-1);
        if (Kind(expression) != "statements") return expression;
        int[] statements = Named(expression).ToArray();
        if (statements.Length == 0 || statements[..^1].Any(n => Kind(n) != "property_declaration") ||
            Kind(statements[^1]) != "jump_expression" || !tree.Children(statements[^1]).Any(n => Text(n) == "return")) return -1;
        return Named(statements[^1]).ToArray() is [var returned] ? returned : -1;
    }
}
