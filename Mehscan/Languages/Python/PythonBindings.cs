using AstGrep;

namespace Mehscan;

internal sealed partial class PythonDocument
{
    private readonly int[] scopes = new int[tree.Count];
    private readonly Dictionary<(int Scope, string Name), Import?> names = [];
    private readonly Dictionary<(int Scope, string Name), int> parameterTypes = [];
    private readonly Dictionary<(int Scope, string Name), (int Site, int Value)> initializers = [];
    private readonly HashSet<int> wildcardImports = [];
    private readonly List<int> calls = [];
    private sealed record Import(string Canonical, int Location, string Method);

    private string Kind(int node) => node < 0 ? "" : tree.KindName(node);
    private int Field(int node, string name) => tree.Field(node, name);
    private string Text(int node) => node < 0 ? "" : source.Preview(tree[node].Start, tree[node].End, boundText: false);
    private string Name(int node, string field) => Text(Field(node, field));
    private IEnumerable<int> Children(int node) => tree.Children(node).Where(i => tree[i].Named && !tree[i].Extra);
    private bool Valid(int node) => node >= 0 && !tree[node].HasError && !tree[node].Missing &&
        !tree.Ancestors(node).Any(i => tree[i].Kind == ushort.MaxValue);
    private SourceMatch Capture(int node) => source.Match(tree[node].Start, tree[node].End, true);
    private Location Locate(int node) => source.Locate(tree[node].Start, tree[node].End);

    internal string Path { get; } = source.Locate(0, 0).Path;

    internal void Index()
    {
        for (int node = 1; node < tree.Count; node++)
        {
            int parent = tree[node].Parent;
            int scope = scopes[node] = IsScope(Kind(parent)) ? parent : scopes[parent];
            switch (Kind(node))
            {
                case "call":
                    calls.Add(node);
                    break;
                case "import_statement" or "import_from_statement" when Valid(node):
                    IndexImport(node, scope);
                    break;
                case "function_definition" or "class_definition":
                    Declare(scope, Field(node, "name"));
                    break;
                case "assignment":
                {
                    int target = Field(node, "left");
                    int value = Field(node, "right");
                    bool stable = Kind(parent) == "expression_statement" && value >= 0 && Valid(node);
                    Declare(scope, target, stable ? node : -1, value);
                    break;
                }
                case "augmented_assignment" or "for_statement" or "for_in_clause":
                    Declare(scope, Field(node, "left"));
                    break;
                case "named_expression" when Kind(scope) is "list_comprehension" or "dictionary_comprehension" or "set_comprehension" or "generator_expression":
                    Declare(scopes[scope], Field(node, "name"));
                    Declare(scope, Field(node, "name"));
                    break;
                case "named_expression":
                    Declare(scope, Field(node, "name"));
                    break;
                case "as_pattern":
                    Declare(scope, Field(node, "alias"));
                    break;
                case "parameters" or "lambda_parameters":
                    foreach (int parameter in Children(node))
                    {
                        int target = Kind(parameter) is "default_parameter" or "typed_default_parameter" ?
                            Field(parameter, "name") : Kind(parameter) == "typed_parameter" ? Children(parameter).FirstOrDefault(-1) : parameter;
                        Declare(scope, target);
                        if (Kind(target) == "identifier" && Field(parameter, "type") is >= 0 and var type)
                            parameterTypes[(scope, Text(target))] = UnwrapType(type);
                    }
                    break;
                case "global_statement" or "nonlocal_statement" or "delete_statement":
                    foreach (int target in Children(node)) Declare(scope, target);
                    break;
                case "case_pattern":
                    // Pattern captures can bind locals for the entire function.
                    for (int n = node + 1; n < tree[node].Next; n++)
                        if (Kind(n) == "identifier") Declare(scope, n);
                    break;
            }
        }
    }

    private static bool IsScope(string kind) => kind is "function_definition" or "class_definition" or "lambda" or
        "list_comprehension" or "dictionary_comprehension" or "set_comprehension" or "generator_expression";

    private static string Head(string name)
    {
        int dot = name.IndexOf('.');
        return dot < 0 ? name : name[..dot];
    }

    private void Declare(int scope, int target, int site = -1, int value = -1)
    {
        switch (Kind(target))
        {
            case "identifier":
                var key = (scope, Text(target));
                if (site >= 0 && names.TryAdd(key, null))
                    initializers[key] = (site, value);
                else
                {
                    names[key] = null;
                    initializers.Remove(key);
                }
                parameterTypes.Remove(key);
                break;
            case "attribute":
                Declare(scope, Field(target, "object"));
                break;
            case "subscript":
                Declare(scope, Field(target, "value"));
                break;
            case "pattern_list" or "tuple_pattern" or "list_pattern" or "tuple" or "list" or "list_splat_pattern" or
                "dictionary_splat_pattern" or "as_pattern_target" or "expression_list" or "parenthesized_expression":
                foreach (int child in Children(target)) Declare(scope, child);
                break;
        }
    }

    private void IndexImport(int node, int scope)
    {
        int module = Field(node, "module_name");
        int parent = tree[node].Parent;
        bool unconditional = parent == 0 || parent == Field(scope, "body");
        foreach (int child in Children(node))
        {
            if (child == module) continue;
            if (Kind(child) == "wildcard_import") { wildcardImports.Add(scope); continue; }

            int imported = Kind(child) == "aliased_import" ? Field(child, "name") : child;
            if (Kind(imported) != "dotted_name") continue;
            string name = QualifiedName(imported) ?? "";
            string local = Kind(child) == "aliased_import" ? Name(child, "alias") : Head(name);
            if (local.Length == 0) continue;
            string? canonical = Kind(module) == "relative_import" ? RelativeImport(module, name) :
                module >= 0 && QualifiedName(module) is {} from ? from + "." + name :
                module < 0 ? (Kind(child) == "aliased_import" ? name : local) : null;
            var key = (scope, local);
            parameterTypes.Remove(key);
            initializers.Remove(key);
            Import? row = unconditional && canonical != null
                ? new(canonical, node, Kind(child) == "aliased_import" ? "alias" : module < 0 ? "imported_namespace" : "static_import") : null;
            if (!names.TryAdd(key, row) && (names[key]?.Canonical != row?.Canonical || row == null))
                names[key] = null;
        }
    }

    private int UnwrapType(int node) => Kind(node) == "type" ? Children(node).FirstOrDefault(-1) : node;

    private string? QualifiedName(int node, int depth = 0) => Kind(node) switch
    {
        "identifier" => Text(node),
        "dotted_name" => string.Join('.', Children(node).Where(i => Kind(i) == "identifier").Select(Text)),
        "attribute" when depth < 12 && QualifiedName(Field(node, "object"), depth + 1) is {} owner => owner + "." + Name(node, "attribute"),
        _ => null
    };

    private string RelativeImport(int module, string member)
    {
        string prefix = Text(module).Trim();
        return prefix.EndsWith('.') ? prefix + member : prefix + "." + member;
    }

    private IEnumerable<int> LookupScopes(int node)
    {
        for (int scope = scopes[node]; ; scope = scopes[scope])
        {
            yield return scope;
            if (scope == 0) yield break;
            if (Kind(scopes[scope]) == "class_definition") scope = scopes[scope];
        }
    }

    private int Initializer(int name)
    {
        if (Kind(name) != "identifier") return -1;
        string key = Text(name);
        foreach (int scope in LookupScopes(name))
        {
            if (wildcardImports.Contains(scope)) break;
            if (!names.ContainsKey((scope, key))) continue;
            if (!initializers.TryGetValue((scope, key), out var initializer) || initializer.Value >= name) break;
            int block = tree[tree[initializer.Site].Parent].Parent;
            if (block >= 0 && name < tree[block].Next && name > block)
                return initializer.Value;
            break;
        }
        return -1;
    }

    private ResolvedSymbol? Resolve(int node, IReadOnlySet<string> localModules, bool allowProject = false)
    {
        if (QualifiedName(node) is not { Length: > 0 } name) return null;
        string head = Head(name);
        foreach (int scope in LookupScopes(node))
        {
            if (wildcardImports.Contains(scope)) return null;
            if (!names.TryGetValue((scope, head), out var import)) continue;
            if (import == null || tree[import.Location].End > tree[node].Start ||
                !allowProject && (import.Canonical.StartsWith('.') || localModules.Contains(Head(import.Canonical)))) return null;
            return new(CanonicalName(import.Canonical + name[head.Length..]), name, import.Method, "high");
        }
        return name is "eval" or "exec" or "compile" or "open" ? new(name, name, "unqualified", "high") : null;
    }

    private static string CanonicalName(string name) => name.StartsWith("builtins.", StringComparison.Ordinal) ? name["builtins.".Length..] : name;
}
