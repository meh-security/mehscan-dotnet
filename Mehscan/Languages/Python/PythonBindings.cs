using AstGrep;

namespace Mehscan;

internal sealed partial class PythonDocument
{
    private readonly int[] scopes = new int[tree.Count];
    private readonly Dictionary<(int Scope, string Name), Import?> names = [];
    private readonly Dictionary<(int Scope, string Name), int> parameterTypes = [];
    private readonly Dictionary<(int Scope, string Name), (int Site, int Value)> initializers = [];
    private readonly HashSet<string> memberWrites = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> moduleFunctions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> moduleClasses = new(StringComparer.Ordinal);
    private readonly Dictionary<int, int> contextBlocks = [];
    private readonly HashSet<int> wildcardImports = [];
    private readonly List<(string Module, int Site)> moduleWildcardImports = [];
    private bool unresolvedModuleWildcard;
    private PythonProject? bindingProject;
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
                    string name = Name(node, "name");
                    bool firstDefinition = !names.ContainsKey((scope, name));
                    Declare(scope, Field(node, "name"));
                    if (Kind(node) == "function_definition")
                    {
                        if (Kind(scope) == "class_definition") IndexClassMethod(scope, node);
                        if (scope == 0 && firstDefinition && ModuleFunction(node)) moduleFunctions.Add(name, node);
                        if (firstDefinition && connectionCallables != null) connectionCallables[(scope, name)] = node;
                    }
                    else if (scope == 0 && firstDefinition && ModuleFunction(node))
                        moduleClasses.Add(name, node);
                    break;
                case "return_statement" when Kind(scope) == "function_definition":
                    if (Kind(scopes[scope]) == "class_definition")
                        IndexClassReturn(scope, node);
                    break;
                case "yield" when Kind(scope) == "function_definition":
                    (generatorFunctions ??= []).Add(scope);
                    break;
                case "assignment":
                {
                    int target = Field(node, "left");
                    int value = Field(node, "right");
                    bool stable = Kind(parent) == "expression_statement" && value >= 0 && Valid(node);
                    Declare(scope, target, stable ? node : -1, value);
                    if (Kind(target) == "attribute") IndexFieldAssignment(target, value, scope);
                    break;
                }
                case "augmented_assignment" or "for_statement" or "for_in_clause":
                    int left = Field(node, "left");
                    Declare(scope, left);
                    if (Kind(left) == "attribute") IndexFieldAssignment(left, -1, scope);
                    break;
                case "named_expression" when Kind(scope) is "list_comprehension" or "dictionary_comprehension" or "set_comprehension" or "generator_expression":
                    Declare(scopes[scope], Field(node, "name"));
                    Declare(scope, Field(node, "name"));
                    break;
                case "named_expression":
                    Declare(scope, Field(node, "name"));
                    break;
                case "as_pattern":
                    IndexAlias(node, scope);
                    break;
                case "parameters" or "lambda_parameters":
                    foreach (int parameter in Children(node))
                    {
                        int target = Kind(parameter) is "default_parameter" or "typed_default_parameter" ?
                            Field(parameter, "name") : Kind(parameter) == "typed_parameter" ? Children(parameter).FirstOrDefault(-1) : parameter;
                        Declare(scope, target);
                        if (Kind(target) == "identifier" && Field(parameter, "type") is >= 0 and var type)
                            parameterTypes[(scope, Text(target))] = UnwrapType(type);
                        RecordFirstConnectionParameter(node, scope, target);
                        if (Kind(target) == "identifier" && Kind(scope) == "function_definition")
                            flowParameters[(scope, Text(target))] = target;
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
                if (site >= 0 || repeatedAssignments != null) TrackFlowAssignment(key, site);
                if (classMethods.ContainsKey(key)) classMethods[key] = -1;
                if (names.ContainsKey(key))
                {
                    if (instanceParameters.GetValueOrDefault(scope) == key.Item2)
                        instanceParameters[scope] = null;
                    InvalidateMethodParameter(scope, key.Item2);
                }
                if (site >= 0 && names.TryAdd(key, null))
                    initializers[key] = (site, value);
                else
                {
                    names[key] = null;
                    initializers.Remove(key);
                }
                parameterTypes.Remove(key);
                flowParameters.Remove(key);
                connectionCallables?.Remove(key);
                InvalidateConnectionParameter(key);
                TrackConnectionAssignment(key, site, value);
                if (scope == 0)
                {
                    moduleFunctions.Remove(key.Item2);
                    moduleClasses.Remove(key.Item2);
                }
                break;
            case "attribute":
                if (QualifiedName(target) is {} attribute) memberWrites.Add(attribute);
                break;
            case "pattern_list" or "tuple_pattern" or "list_pattern" or "tuple" or "list" or "list_splat_pattern" or
                "dictionary_splat_pattern" or "as_pattern_target" or "expression_list" or "parenthesized_expression":
                foreach (int child in Children(target)) Declare(scope, child);
                break;
        }
    }

    private void IndexAlias(int node, int scope)
    {
        int alias = Field(node, "alias");
        int item = tree[node].Parent;
        int clause = item >= 0 ? tree[item].Parent : -1;
        int statement = clause >= 0 ? tree[clause].Parent : -1;
        if (Kind(item) == "with_item" && Kind(statement) == "with_statement" && Field(statement, "body") is >= 0 and var body)
        {
            int target = Kind(alias) == "as_pattern_target" ? Children(alias).FirstOrDefault(-1) : alias;
            int value = Children(node).FirstOrDefault(i => i != alias, -1);
            if (value >= 0 && Kind(target) == "identifier")
            {
                contextBlocks[node] = body;
                int context = value;
                while (Kind(context) == "parenthesized_expression") context = Children(context).FirstOrDefault(-1);
                if (Kind(context) == "call")
                    enteredContexts[context] = tree.Children(statement).Any(child => Kind(child) == "async");
                Declare(scope, target, node, value);
                return;
            }
        }
        Declare(scope, alias);
    }

    private bool MemberWritten(int node)
    {
        while (Kind(node) == "attribute")
        {
            if (QualifiedName(node) is {} name && memberWrites.Contains(name)) return true;
            node = Field(node, "object");
        }
        return false;
    }

    private void IndexImport(int node, int scope)
    {
        int module = Field(node, "module_name");
        int parent = tree[node].Parent;
        bool unconditional = parent == 0 || parent == Field(scope, "body");
        foreach (int child in Children(node))
        {
            if (child == module) continue;
            if (Kind(child) == "wildcard_import")
            {
                wildcardImports.Add(scope);
                if (scope == 0)
                {
                    string? importedModule = Kind(module) == "relative_import" ? Text(module) : QualifiedName(module);
                    if (unconditional && importedModule is { Length: > 0 }) moduleWildcardImports.Add((importedModule, node));
                    else unresolvedModuleWildcard = true;
                }
                continue;
            }

            int imported = Kind(child) == "aliased_import" ? Field(child, "name") : child;
            if (Kind(imported) != "dotted_name") continue;
            string name = QualifiedName(imported) ?? "";
            string local = Kind(child) == "aliased_import" ? Name(child, "alias") : Head(name);
            if (local.Length == 0) continue;
            string? canonical = Kind(module) == "relative_import" ? RelativeImport(module, name) :
                module >= 0 && QualifiedName(module) is {} from ? from + "." + name :
                module < 0 ? (Kind(child) == "aliased_import" ? name : local) : null;
            var key = (scope, local);
            repeatedAssignments?.Remove(key);
            if (classMethods.ContainsKey(key)) classMethods[key] = -1;
            parameterTypes.Remove(key);
            flowParameters.Remove(key);
            initializers.Remove(key);
            InvalidateMethodParameter(scope, local);
            connectionCallables?.Remove(key);
            InvalidateConnectionParameter(key);
            TrackConnectionAssignment(key, -1, -1);
            if (scope == 0)
            {
                moduleFunctions.Remove(local);
                moduleClasses.Remove(local);
            }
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
            if (!names.ContainsKey((scope, key)))
            {
                if (!WildcardsLeave(scope, key, -1)) break;
                continue;
            }
            if (!initializers.TryGetValue((scope, key), out var initializer) || initializer.Value >= name ||
                !WildcardsLeave(scope, key, initializer.Site)) break;
            int block = contextBlocks.GetValueOrDefault(initializer.Site, tree[tree[initializer.Site].Parent].Parent);
            if (block >= 0 && name < tree[block].Next && name > block)
                return initializer.Value;
            break;
        }
        return -1;
    }

    private ResolvedSymbol? Resolve(int node, IReadOnlySet<string> localModules, bool allowProject = false, bool scalarBuiltins = false)
    {
        if (QualifiedName(node) is not { Length: > 0 } name || MemberWritten(node)) return null;
        string head = Head(name);
        foreach (int scope in LookupScopes(node))
        {
            if (!names.TryGetValue((scope, head), out var import))
            {
                if (!WildcardsLeave(scope, head, -1)) return null;
                continue;
            }
            if (import == null || tree[import.Location].End > tree[node].Start || !WildcardsLeave(scope, head, import.Location) ||
                !allowProject && (import.Canonical.StartsWith('.') || localModules.Contains(Head(import.Canonical)))) return null;
            return new(CanonicalName(import.Canonical + name[head.Length..]), name, import.Method, "high");
        }
        return name is "eval" or "exec" or "compile" or "open" || scalarBuiltins && name is ("str" or "int" or "bool" or "float") ?
            new(name, name, "unqualified", "high") : null;
    }

    private bool WildcardsLeave(int scope, string name, int binding) => !wildcardImports.Contains(scope) ||
        scope == 0 && !unresolvedModuleWildcard && moduleWildcardImports.Count <= 32 &&
        moduleWildcardImports.All(star => star.Site < binding || bindingProject?.WildcardExports(this, star.Module, name) == false);

    private static string CanonicalName(string name) => name.StartsWith("builtins.", StringComparison.Ordinal) ? name["builtins.".Length..] : name;
}
