using AstGrep;

namespace Mehscan;

internal sealed partial class PhpDocument(SourceText source, SyntaxTree tree)
{
    internal readonly record struct Reference(PhpDocument Document, int Node);
    private sealed class NamespaceBindings(string name)
    {
        internal string Name { get; } = name;
        internal Dictionary<string, string?> Functions { get; } = new(StringComparer.OrdinalIgnoreCase);
        internal Dictionary<string, string?> Classes { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private readonly int[] scopes = new int[tree.Count];
    private readonly int[] classes = new int[tree.Count];
    private readonly NamespaceBindings[] namespaces = new NamespaceBindings[tree.Count];
    private readonly Dictionary<(int Scope, string Variable), List<int>> writes = [];
    private readonly Dictionary<(int Scope, string Variable), int> types = [];
    private readonly Dictionary<(int Class, string Name), int> propertyTypes = [];
    private readonly Dictionary<int, List<int>> callsByScope = [];
    private readonly Dictionary<int, List<int>> includes = [];
    private readonly List<int> calls = [];
    private readonly HashSet<string> functions = new(StringComparer.OrdinalIgnoreCase);
    private PhpProject project = null!;

    internal string Path { get; } = source.Locate(0, 0).Path;
    internal IEnumerable<string> Functions => functions;
    internal List<(string Name, int Site, bool Function)> Symbols { get; } = [];
    private int First(int node) => Children(node).FirstOrDefault(-1);
    private string Kind(int node) => node < 0 ? "" : tree.KindName(node);
    private int Field(int node, string name) => tree.Field(node, name);
    private int Parent(int node) => node < 0 ? -1 : tree[node].Parent;
    private int Scope(int node) => node < 0 ? 0 : scopes[node];
    private IEnumerable<int> Children(int node) => tree.Children(node).Where(i => tree[i].Named && !tree[i].Extra);
    private string Text(int node) => node < 0 ? "" : source.Preview(tree[node].Start, tree[node].End, boundText: false);
    private string FieldText(int node, string field) => Text(Field(node, field));
    private Location Locate(int node) => source.Locate(tree[node].Start, tree[node].End);
    private SourceMatch Capture(int node) => source.Match(tree[node].Start, tree[node].End, true);
    private bool Valid(int node) => node >= 0 && !tree[node].HasError && !tree[node].Missing && !tree.Ancestors(node).Any(i => tree[i].Kind == ushort.MaxValue);

    internal void Attach(PhpProject index) => project = index;

    internal void Index()
    {
        NamespaceBindings current = new("");
        namespaces[0] = current;
        for (int i = 1; i < tree.Count; i++)
        {
            int parent = Parent(i);
            string kind = Kind(i), parentKind = Kind(parent);
            scopes[i] = IsCallable(parentKind) ? parent : scopes[parent];
            classes[i] = parentKind is "class_declaration" or "trait_declaration" ? parent : classes[parent];
            if (kind == "namespace_definition" && parent == 0)
            {
                namespaces[i] = new(FieldText(i, "name").Trim('\\').ToLowerInvariant());
                if (Field(i, "body") < 0) current = namespaces[i];
            }
            else namespaces[i] = parent == 0 ? current : namespaces[parent];
            IndexOutput(i, kind);

            switch (kind)
            {
                case "function_definition":
                    string function = Qualified(namespaces[i].Name, FieldText(i, "name"));
                    functions.Add(function);
                    Symbols.Add((function, i, true));
                    break;
                case "class_declaration" or "interface_declaration" or "enum_declaration" or "trait_declaration":
                    string type = ClassName(i);
                    Symbols.Add((type, i, false));
                    break;
                case "namespace_use_declaration" when scopes[i] == 0:
                    IndexImports(i);
                    break;
                case "simple_parameter" or "property_promotion_parameter":
                    if (Field(i, "name") is >= 0 and var parameter && Field(i, "type") is >= 0 and var annotation)
                    {
                        types[(Scope(i), Text(parameter))] = annotation;
                        if (kind == "property_promotion_parameter") propertyTypes[(classes[i], Text(parameter).TrimStart('$'))] = annotation;
                    }
                    break;
                case "property_declaration":
                    if (Field(i, "type") is >= 0 and var propertyType)
                        foreach (int item in Children(i))
                            if (Kind(item) == "property_element" && Field(item, "name") is >= 0 and var property)
                                propertyTypes[(classes[i], Text(property).TrimStart('$'))] = propertyType;
                    break;
                case "assignment_expression" or "augmented_assignment_expression" or "reference_assignment_expression":
                    TrackWrite(Field(i, "left"), i);
                    break;
                case "function_call_expression" or "member_call_expression" or "scoped_call_expression" or "nullsafe_member_call_expression" or "object_creation_expression":
                    calls.Add(i);
                    if (!callsByScope.TryGetValue(Scope(i), out var sites)) callsByScope[Scope(i)] = sites = [];
                    sites.Add(i);
                    break;
                case "include_expression" or "include_once_expression" or "require_expression" or "require_once_expression":
                    if (!includes.TryGetValue(Scope(i), out var entries)) includes[Scope(i)] = entries = [];
                    entries.Add(i);
                    break;
                case "unset_statement" or "global_declaration" or "function_static_declaration" or "update_expression":
                    foreach (int child in Children(i)) TrackWrite(child, i);
                    break;
                case "foreach_statement":
                    foreach (int child in Children(i).Skip(1).TakeWhile(child => child != Field(i, "body")))
                        TrackWrite(child, i);
                    break;
            }
        }
    }

    private static bool IsCallable(string kind) => kind is "function_definition" or "method_declaration" or "anonymous_function" or "arrow_function";

    private void TrackWrite(int target, int site)
    {
        target = Unwrap(target);
        switch (Kind(target))
        {
            case "variable_name":
                string variable = Text(target);
                if (variable.Contains('{') || variable.Count(ch => ch == '$') != 1) return;
                var key = (Scope(site), variable);
                if (!writes.TryGetValue(key, out var row)) writes[key] = row = [];
                if (row.Count == 0 || row[^1] != site) row.Add(site);
                break;
            case "subscript_expression":
                TrackWrite(Children(target).FirstOrDefault(-1), site);
                break;
            case "pair" or "list_literal" or "array_creation_expression" or "array_element_initializer" or "static_variable_declaration":
                foreach (int child in Children(target)) TrackWrite(child, site);
                break;
        }
    }

    private void IndexImports(int statement)
    {
        var binding = namespaces[statement];
        var group = Children(statement).FirstOrDefault(n => Kind(n) == "namespace_use_group", -1);
        string prefix = group < 0 ? "" : Text(Children(statement).FirstOrDefault(n => Kind(n) == "namespace_name", -1)).Trim('\\');
        bool functionGroup = tree.Children(statement).Any(n => Kind(n) == "function");
        if (tree.Children(statement).Any(n => Kind(n) == "const")) return;
        foreach (int item in Children(group < 0 ? statement : group).Where(n => Kind(n) == "namespace_use_clause"))
        {
            int name = Children(item).FirstOrDefault(n => Kind(n) is "qualified_name" or "name" or "namespace_name", -1);
            if (name < 0 || tree.Children(item).Any(n => Kind(n) == "const")) continue;
            string target = Qualified(prefix, Text(name).Trim('\\')).ToLowerInvariant();
            string alias = FieldText(item, "alias");
            if (alias.Length == 0)
                alias = target[(target.LastIndexOf('\\') + 1)..];
            var table = functionGroup || tree.Children(item).Any(n => Kind(n) == "function") ? binding.Functions : binding.Classes;
            if (!table.TryAdd(alias, target) && table[alias] != target) table[alias] = null;
        }
    }

    private static string Qualified(string ns, string name) => ns.Length == 0 ? name : ns + "\\" + name;

    private string? Resolve(int node, bool function, bool allowOwned = false)
    {
        node = Unwrap(node);
        if (Kind(node) is "named_type" or "optional_type")
        {
            node = Children(node).FirstOrDefault(-1);
            if (Kind(node) == "named_type") node = Children(node).FirstOrDefault(-1);
        }
        if (Kind(node) is not ("name" or "qualified_name" or "relative_name" or "namespace_name")) return null;
        string observed = Text(node).Trim().ToLowerInvariant();
        var ns = namespaces[node];
        var table = function ? ns.Functions : ns.Classes;
        string canonical;
        if (observed.StartsWith('\\')) canonical = observed.TrimStart('\\');
        else if (observed.StartsWith("namespace\\", StringComparison.Ordinal)) canonical = Qualified(ns.Name, observed[10..]);
        else
        {
            int slash = observed.IndexOf('\\');
            string head = slash < 0 ? observed : observed[..slash];
            bool alias = (function && slash >= 0 ? ns.Classes : table).TryGetValue(head, out string? imported);
            if (alias)
            {
                if (imported == null) return null;
                canonical = slash < 0 ? imported : imported + observed[slash..];
            }
            else if (!function || slash >= 0 || project.IsFunction(Qualified(ns.Name, observed))) canonical = Qualified(ns.Name, observed);
            else canonical = observed;
        }
        if (!allowOwned && (function ? project.IsFunction(canonical) : project.IsClass(canonical))) return null;
        return canonical;
    }

    private int Unwrap(int node)
    {
        while (Kind(node) is "argument" or "parenthesized_expression") node = Children(node).FirstOrDefault(-1);
        return node;
    }

    private string? ExactBuiltin(int call)
    {
        int function = Field(call, "function");
        string? name = Resolve(function, true);
        if (name == null) return null;
        var scope = namespaces[function];
        return scope.Name.Length == 0 || Kind(function) == "qualified_name" || scope.Functions.ContainsKey(Text(function)) ? name : null;
    }

    private int[]? Arguments(int call)
    {
        int list = Field(call, "arguments");
        if (list < 0) list = Children(call).FirstOrDefault(n => Kind(n) == "arguments", -1);
        if (list < 0) return [];
        List<int> args = [];
        foreach (int argument in Children(list))
        {
            if (Kind(argument) != "argument" || Field(argument, "name") >= 0 ||
                Children(argument).ToArray() is not [var value] || Kind(value) is "variadic_unpacking" or "variadic_placeholder" ||
                args.Count == 32) return null;
            int operand = Unwrap(value);
            if (operand < 0) return null;
            args.Add(operand);
        }
        return [.. args];
    }

    private string? StringValue(int node)
    {
        node = Unwrap(node);
        if (Kind(node) is not ("string" or "encapsed_string") || Children(node).Any(n => Kind(n) != "string_content")) return null;
        string text = Text(node);
        return text.Length >= 2 && text[0] is '\'' or '"' && text[^1] == text[0] ? text[1..^1] : null;
    }

    private bool MandatoryBefore(int site, int use)
    {
        if (site < 0 || use < 0 || tree[site].End > tree[use].Start || Scope(site) != Scope(use)) return false;
        int statement = Parent(site);
        int block = Parent(statement);
        return Kind(statement) == "expression_statement" && (Kind(block) is "program" or "compound_statement") &&
            use > block && use < tree[block].Next;
    }
}
