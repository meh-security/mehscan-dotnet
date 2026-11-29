using AstGrep;
using System.Text;

namespace Mehscan;

// File-local C/C++ lookup for the buffer-write rules. This mirrors the bounded
// source lookup in the reference scanner. It performs no preprocessing or linking.
internal sealed class NativeCallIndex
{
    private sealed record Binding(int Node, int Start, string? Target, bool Namespace, bool Local);
    private readonly SyntaxTree tree;
    private readonly Dictionary<(int Scope, string Name), List<Binding>> bindings = [];
    private Dictionary<(int Scope, string Name), List<Binding>>? unnamedNamespaceBindings;
    private readonly HashSet<string> definitions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> macros = new(StringComparer.Ordinal);
    private readonly Dictionary<int, Dictionary<string, int>> imports = [];
    private readonly HashSet<string> aliases = new(StringComparer.Ordinal);
    private readonly bool hasFileStreams;

    private bool indexed;
    public NativeCallIndex(SyntaxTree tree)
    {
        this.tree = tree;
        hasFileStreams = tree.Language == Language.Cpp && tree.Source.IndexOf("fstream"u8) >= 0;
    }

    public int Field(int node, string name) => tree.Field(node, name);

    public int ArgumentCount(int call)
    {
        int args = Field(call, "arguments");
        if (args < 0) return 0;
        int count = 0;
        for (int i = args + 1; i < tree[args].Next; i = tree[i].Next)
            if (tree[i].Named && Kind(i) != "comment") count++;
        return count;
    }

    private IEnumerable<int> Children(int n)
    {
        for (int i = n + 1; i < tree[n].Next; i = tree[i].Next) yield return i;
    }

    private IEnumerable<int> Ancestors(int n)
    {
        for (int i = tree[n].Parent; i >= 0; i = tree[i].Parent) yield return i;
    }

    private string Kind(int n) => tree.KindName(n);
    private string Text(int n) => Encoding.UTF8.GetString(tree.Text(n));
    private string Compact(int n) => string.Concat(Text(n).Where(c => !char.IsWhiteSpace(c)));
    internal static bool Identifier(string value) => value.Length > 0 && !char.IsAsciiDigit(value[0]) &&
        value.All(c => c == '_' || char.IsAsciiLetterOrDigit(c));
    public static int Arity(string name) => name switch
    {
        "strcpy" or "strcat" => 2, "memcpy" or "memmove" or "strncpy" or "strncat" => 3, _ => 0
    };

    private void Index(int n)
    {
        int decl;
        switch (Kind(n))
        {
            case "for_range_loop": case "lambda_capture_initializer": case "structured_binding_declarator":
                foreach (var (scope, identifier) in IntroducedNames(n))
                    AddToScope(n, Text(identifier), null, false, scope);
                return;
            case "namespace_definition":
                int nameNode = Field(n, "name");
                if (nameNode < 0) return;
                string name = Text(nameNode);
                if (Identifier(name)) Add(n, name, name == "std" && !Ancestors(n).Any(i => Kind(i) == "namespace_definition") ? "std" : null, true);
                return;
            case "namespace_alias_definition":
                var alias = Compact(n);
                int eq = alias.IndexOf('=');
                if (eq > "namespace".Length && alias.EndsWith(';'))
                    Add(n, alias["namespace".Length..eq], alias[(eq + 1)..^1], true);
                return;
            case "using_declaration":
                IndexUsing(n);
                return;
            case "preproc_def":
            case "preproc_function_def":
                int macro = Field(n, "name");
                if (macro >= 0)
                {
                    macros.TryAdd(Text(macro), tree[n].Start);
                    Add(n, Text(macro), null);
                }
                return;
            case "declaration":
            case "field_declaration":
                foreach (int child in Children(n))
                {
                    if (tree.FieldName(child) != "declarator") continue;
                    string? declared = DeclarationName(child);
                    if (declared == null) continue;
                    if (Kind(n) == "declaration" && FunctionName(child) is not null)
                    {
                        if (hasFileStreams && StreamObjectDeclarator(n, child))
                        {
                            Add(child, declared, null);
                            continue;
                        }
                        var owner = NamespacePath(n);
                        if (owner.Length > 0 && owner != "std") definitions.Add(owner + "::" + declared);
                    }
                    else if (Kind(child) != "init_declarator") Add(n, declared, null);
                }
                return;
            case "function_definition":
                decl = Field(n, "declarator");
                if (FunctionName(decl) is {} function)
                    definitions.Add(Qualify(NamespacePath(n, includeClasses: true), function.TrimStart(':')));
                break;
            case "init_declarator":
            case "parameter_declaration":
            case "optional_parameter_declaration":
                decl = Field(n, "declarator");
                break;
            case "type_definition":
                decl = Field(n, "declarator");
                break;
            case "class_specifier":
            case "struct_specifier":
            case "alias_declaration":
                decl = Field(n, "name");
                break;
            default: return;
        }
        if (DeclarationName(decl) is not {} binding) return;
        string? target = null;
        if (Kind(n) == "init_declarator" && !Macro("auto", n) && !Macro("const", n) &&
            ConstantAlias(n, decl) && Field(n, "value") is var value && value >= 0)
        {
            target = Compact(value);
            if (target.StartsWith('&')) target = target[1..];
        }
        Add(n, binding, target);
    }

    private void IndexUsing(int n)
    {
        string text = Compact(n);
        if (!text.EndsWith(';')) return;
        if (!text.StartsWith("usingnamespace", StringComparison.Ordinal))
        {
            int sep = text.LastIndexOf("::", StringComparison.Ordinal);
            if (sep >= 5 && Identifier(text[(sep + 2)..^1])) Add(n, text[(sep + 2)..^1], text[5..^1]);
            return;
        }
        int scope = Ancestors(n).FirstOrDefault(i => Kind(i) is "compound_statement" or "namespace_definition" or "translation_unit", -1);
        if (scope < 0) return;
        string target = text["usingnamespace".Length..^1];
        for (int depth = 0; depth < 4 && Lookup(n, target) is { Namespace: true, Target: {} next } && next != target; depth++)
            target = next;
        if (!imports.TryGetValue(scope, out var names)) imports[scope] = names = new(StringComparer.Ordinal);
        if (target.StartsWith("::", StringComparison.Ordinal)) names.TryAdd(target[2..], tree[n].Start);
        else foreach (var prefix in Prefixes(NamespacePath(n))) names.TryAdd(Qualify(prefix, target), tree[n].Start);
    }

    internal string? DeclarationName(int node)
    {
        if (node < 0) return null;
        int end = tree[node].Next;
        for (int i = node; i < end;)
        {
            switch (Kind(i))
            {
                case "identifier": case "field_identifier": case "type_identifier": return Text(i);
                case "qualified_identifier": case "scoped_identifier": i = tree[i].Next; break;
                default:
                    int declarator = Field(i, "declarator");
                    if (declarator >= 0) { i = declarator; end = tree[i].Next; }
                    else i++;
                    break;
            }
        }
        return null;
    }

    private int FunctionDeclarator(int decl)
    {
        if (decl >= 0)
            for (int i = decl; i < tree[decl].Next; i++)
                if (Kind(i) == "function_declarator") return Field(i, "declarator");
        return -1;
    }
    private string? FunctionName(int decl)
    {
        int n = FunctionDeclarator(decl);
        return n >= 0 && Kind(n) is ("identifier" or "field_identifier" or "qualified_identifier") ? Compact(n) : null;
    }
    public string? EnclosingSymbol(int call)
    {
        foreach (int ancestor in Ancestors(call))
            if (Kind(ancestor) == "function_definition")
            {
                int name = FunctionDeclarator(Field(ancestor, "declarator"));
                if (name >= 0) return Text(name);
            }
        return null;
    }

    private bool ConstantAlias(int node, int decl)
    {
        int parent = tree[node].Parent;
        int type = Field(parent, "type");
        bool inferred = type >= 0 && tree.Text(type).SequenceEqual("auto"u8);
        bool functionPointer = false;
        bool? pointerConst = null;
        for (int depth = 0; decl >= 0 && depth < 16; depth++)
        {
            string kind = Kind(decl);
            if (kind == "function_declarator") functionPointer = true;
            if (kind == "pointer_declarator") pointerConst = HasConst(decl);
            if (kind == "identifier") return (inferred || functionPointer) && (pointerConst ?? HasConst(parent));
            int next = Field(decl, "declarator");
            if (next < 0 && kind is ("parenthesized_declarator" or "reference_declarator"))
                next = Children(decl).FirstOrDefault(i => tree[i].Named && Kind(i) != "type_qualifier", -1);
            decl = next;
        }
        return false;
    }
    private bool HasConst(int node) => Children(node).Any(i => Kind(i) == "type_qualifier" && tree.Text(i).SequenceEqual("const"u8));
    internal bool Macro(string name, int n)
    {
        EnsureIndexed();
        return macros.TryGetValue(name, out int start) && start <= tree[n].Start;
    }

    private static string Qualify(string prefix, string name) => prefix.Length == 0 ? name : prefix + "::" + name;
    private string NamespacePath(int n, bool includeClasses = false) => string.Join("::", Ancestors(n).Where(i =>
        Kind(i) == "namespace_definition" || includeClasses && Kind(i) is ("class_specifier" or "struct_specifier"))
        .Select(i => Field(i, "name")).Where(i => i >= 0).Reverse().Select(Compact));
    private static IEnumerable<string> Prefixes(string prefix)
    {
        while (true)
        {
            yield return prefix;
            if (prefix.Length == 0) yield break;
            int split = prefix.LastIndexOf("::", StringComparison.Ordinal);
            prefix = split < 0 ? "" : prefix[..split];
        }
    }

    private void Add(int node, string name, string? target, bool isNamespace = false)
    {
        bool parameter = Kind(node) is "parameter_declaration" or "optional_parameter_declaration";
        if (parameter && !Ancestors(node).Any(i => Kind(i) is "function_definition" or "lambda_expression")) return;
        int scope = BindingScope(node, parameter);
        if (scope >= 0) AddToScope(node, name, target, isNamespace, scope);
    }

    private void AddToScope(int node, string name, string? target, bool isNamespace, int scope)
    {
        string kind = Kind(scope);
        if (!isNamespace && Arity(name) > 0 && Kind(node) != "using_declaration" && kind == "namespace_definition")
            definitions.Add(Qualify(NamespacePath(node), name));
        if (target != null && !isNamespace) aliases.Add(name);
        if (!bindings.TryGetValue((scope, name), out var items)) bindings[(scope, name)] = items = [];
        var binding = new Binding(node, kind == "field_declaration_list" ? tree[scope].Start : tree[node].Start, target, isNamespace,
            kind is not ("namespace_definition" or "translation_unit" or "field_declaration_list"));
        items.Add(binding);
        if (hasFileStreams && kind == "namespace_definition" && Field(scope, "name") < 0 && BindingScope(scope, false) is >= 0 and var parent)
        {
            var imports = unnamedNamespaceBindings ??= [];
            if (!imports.TryGetValue((parent, name), out var imported)) imports[(parent, name)] = imported = [];
            imported.Add(binding);
        }
    }

    // C++ also introduces names outside ordinary declaration nodes.
    internal IEnumerable<(int Scope, int Identifier)> IntroducedNames(int node)
    {
        if (Kind(node) == "lambda_capture_initializer")
        {
            int left = Field(node, "left");
            int scope = Ancestors(node).FirstOrDefault(i => Kind(i) == "lambda_expression", -1);
            if (scope >= 0 && left >= 0 && Kind(left) == "identifier") yield return (scope, left);
        }
        else if (Kind(node) == "structured_binding_declarator")
        {
            int scope = BindingScope(node, false);
            foreach (int id in Children(node))
                if (scope >= 0 && Kind(id) == "identifier") yield return (scope, id);
        }
        else if (Kind(node) == "for_range_loop")
        {
            int decl = Field(node, "declarator");
            if (decl < 0) yield break;
            for (int i = decl; i < tree[decl].Next; i++)
                if (Kind(i) == "identifier") yield return (node, i);
        }
    }

    internal int BindingScope(int node, bool parameter)
    {
        foreach (int scope in Ancestors(node))
        {
            string kind = Kind(scope);
            if (kind is "compound_statement" or "field_declaration_list" or "namespace_definition" or "translation_unit" or
                "for_statement" or "for_range_loop" or "catch_clause" or "if_statement" or "switch_statement" or "while_statement" || parameter && kind is ("function_definition" or "lambda_expression"))
                return scope;
        }
        return -1;
    }

    private Binding? InScope(int scope, string name, int position)
    {
        if (bindings.TryGetValue((scope, name), out var items))
            for (int i = items.Count - 1; i >= 0; i--)
                if (items[i].Start <= position) return items[i];
        return null;
    }
    private Binding? Lookup(int node, string name)
    {
        foreach (int scope in Ancestors(node))
            if (InScope(scope, name, tree[node].Start) is {} binding) return binding;
        return null;
    }

    private void EnsureIndexed()
    {
        if (indexed) return;
        indexed = true;
        for (int n = 0; n < tree.Count; n++) Index(n);
    }

    internal int BindingDeclaration(int node, string name)
    {
        EnsureIndexed();
        return Lookup(node, name)?.Node ?? -1;
    }

    internal int StreamBindingDeclaration(int node, string name)
    {
        EnsureIndexed();
        if (unnamedNamespaceBindings == null) return Lookup(node, name)?.Node ?? -1;
        int position = tree[node].Start;
        foreach (int scope in Ancestors(node))
        {
            var binding = InScope(scope, name, position);
            Binding? imported = null;
            if (unnamedNamespaceBindings.TryGetValue((scope, name), out var candidates))
            {
                foreach (var candidate in candidates)
                {
                    if (candidate.Start > position) break;
                    if (imported != null) return -1;
                    imported = candidate;
                }
            }
            if (binding != null || imported != null)
                return binding != null && imported != null ? -1 : (binding ?? imported)!.Node;
        }
        return -1;
    }

    internal string? ImportedType(int node, string name)
    {
        EnsureIndexed();
        return Lookup(node, name) is { Namespace: false, Target: var target } ? target : null;
    }

    internal int BindingPosition(int node, string name)
    {
        EnsureIndexed();
        return Lookup(node, name)?.Start ?? -1;
    }

    internal bool IsGlobalApi(int node, string spelling)
    {
        bool absolute = spelling.StartsWith("::", StringComparison.Ordinal);
        string name = absolute ? spelling[2..] : spelling;
        if (!Identifier(name) || Macro(name, node)) return false;
        if (absolute) return InScope(0, name, tree[node].Start) == null && !definitions.Contains(name);
        if (Lookup(node, name) != null || Prefixes(NamespacePath(node, includeClasses: true))
            .Any(prefix => definitions.Contains(Qualify(prefix, name)))) return false;
        return !Ancestors(node).Any(scope => imports.TryGetValue(scope, out var namespaces) &&
            namespaces.Any(pair => pair.Value <= tree[node].Start && definitions.Contains(Qualify(pair.Key, name))));
    }

    internal bool FreeFunctionName(int function, out string name)
    {
        string? declared = FunctionName(Field(function, "declarator"));
        name = "";
        if (declared == null || !Identifier(declared) ||
            Ancestors(function).Any(n => Kind(n) is "class_specifier" or "struct_specifier" or "function_definition")) return false;
        name = Qualify(NamespacePath(function), declared);
        return true;
    }

    internal string QualifiedName(int node, string name) => name.StartsWith("::", StringComparison.Ordinal)
        ? name[2..] : Qualify(NamespacePath(node), name);

    internal string? OwnedProjectName(int node, string spelling, Func<string, bool> exists, bool types, int depth = 0)
    {
        if (depth >= 6 || spelling.Length == 0) return null;
        EnsureIndexed();
        string name = string.Concat(spelling.Where(c => !char.IsWhiteSpace(c)));
        bool absolute = name.StartsWith("::", StringComparison.Ordinal);
        if (absolute) name = name[2..];
        var parts = name.Split("::");
        if (!parts.All(part => Identifier(part) && !Macro(part, node))) return null;
        if (absolute) return exists(name) ? name : null;
        if (Lookup(node, parts[0]) is {} binding)
        {
            int tail = name.IndexOf("::", StringComparison.Ordinal);
            if (binding.Namespace && binding.Target is {} ns && tail >= 0)
                return OwnedProjectName(binding.Node, ns + name[tail..], exists, types, depth + 1);
            if (Kind(binding.Node) == "using_declaration" && binding.Target is {} imported && tail < 0)
                return OwnedProjectName(binding.Node, imported, exists, types, depth + 1);
            if (types && Kind(binding.Node) == "alias_declaration" && tail < 0)
            {
                int type = Field(binding.Node, "type");
                return type < 0 ? null : OwnedProjectName(binding.Node, Compact(type), exists, true, depth + 1);
            }
            if (!binding.Namespace && (types ? Kind(binding.Node) is not ("class_specifier" or "struct_specifier") :
                Kind(binding.Node) != "function_definition")) return null;
        }
        if (!types && (Ancestors(node).Any(n => Kind(n) is "class_specifier" or "struct_specifier") ||
            Ancestors(node).Where(n => Kind(n) == "function_definition")
                .Any(n => FunctionName(Field(n, "declarator"))?.Contains("::", StringComparison.Ordinal) == true))) return null;
        foreach (string prefix in Prefixes(NamespacePath(node)))
        {
            string candidate = Qualify(prefix, name);
            if (exists(candidate)) return candidate;
        }
        string? found = null;
        foreach (int scope in Ancestors(node))
        {
            if (!imports.TryGetValue(scope, out var namespaces)) continue;
            foreach (var (ns, offset) in namespaces)
            {
                if (offset > tree[node].Start) continue;
                string candidate = Qualify(ns, name);
                if (!exists(candidate)) continue;
                if (found != null && found != candidate) return null;
                found = candidate;
            }
        }
        return found;
    }

    internal bool StandardTemplate(int node, string name)
    {
        EnsureIndexed();
        string spelling = Compact(node);
        int angle = spelling.IndexOf('<');
        if (angle < 0 || Macro(name, node)) return false;
        string head = spelling[..angle];
        if (head == "::std::" + name) return true;
        if (head == "std::" + name)
            return Lookup(node, "std") is null or { Namespace: true, Target: "std" };
        if (head == name) return Lookup(node, name) is { Namespace: false, Target: var imported } &&
            (imported == "std::" + name || imported == "::std::" + name);
        int split = head.LastIndexOf("::", StringComparison.Ordinal);
        return split > 0 && head[(split + 2)..] == name && Lookup(node, head[..split]) is { Namespace: true, Target: "std" or "::std" };
    }

    internal string? StandardFileStream(int node) => StandardStreamType(node) is ("ifstream" or "ofstream" or "fstream") and var stream ? stream : null;

    internal string? StandardStreamType(int node) => node < 0 ? null : StandardStreamType(node, Compact(node), 0);

    private string? StandardStreamType(int node, string spelling, int depth)
    {
        if (depth >= 6) return null;
        int split = spelling.LastIndexOf("::", StringComparison.Ordinal);
        if (split >= 0)
        {
            string name = spelling[(split + 2)..];
            return name is ("ifstream" or "ofstream" or "fstream" or "istream" or "iostream" or "string") &&
                StandardQualifiedName(node, spelling[..split], name) ? name : null;
        }

        if (!Identifier(spelling) || Macro(spelling, node) || Lookup(node, spelling) is not { Namespace: false } binding) return null;
        return Kind(binding.Node) switch
        {
            "using_declaration" when binding.Target is {} target => StandardStreamType(binding.Node, target, depth + 1),
            "alias_declaration" => StandardStreamAlias(binding.Node, depth),
            "type_definition" when Kind(Field(binding.Node, "declarator")) == "type_identifier" =>
                StandardStreamAlias(binding.Node, depth),
            _ => null
        };
    }

    private string? StandardStreamAlias(int binding, int depth)
    {
        int type = Field(binding, "type");
        return type < 0 ? null : StandardStreamType(type, Compact(type), depth + 1);
    }

    internal int ParenthesizedValueParameter(int parameter)
    {
        int type = Field(parameter, "type");
        if (Kind(parameter) != "parameter_declaration" || type < 0 || Kind(type) != "type_identifier" ||
            Field(parameter, "declarator") >= 0 || tree[type].Start != tree[parameter].Start || tree[type].End != tree[parameter].End) return -1;
        int binding = BindingDeclaration(type, Text(type));
        return binding >= 0 && Kind(binding) is ("declaration" or "init_declarator" or "parameter_declaration" or "optional_parameter_declaration")
            ? type : -1;
    }

    private bool StreamObjectDeclarator(int declaration, int declarator)
    {
        // The grammar can read a parenthesized value as a parameter type.
        if (Kind(declarator) != "function_declarator" || Field(declarator, "declarator") is not (>= 0 and var name) ||
            Kind(name) != "identifier") return false;
        int args = Field(declarator, "parameters");
        if (args < 0 || tree[args].End != tree[declarator].End) return false;
        int count = 0;
        foreach (int parameter in Children(args))
        {
            if (!tree[parameter].Named || tree[parameter].Extra) continue;
            if (++count > 2 || ParenthesizedValueParameter(parameter) < 0) return false;
        }
        return count > 0 && StandardFileStream(Field(declaration, "type")) != null;
    }

    internal bool StandardApi(int node, string name)
    {
        if (node < 0 || Macro(name, node)) return false;
        string spelling = Compact(node);
        if (spelling == name && Lookup(node, name) is { Namespace: false, Target: {} target } binding && Kind(binding.Node) == "using_declaration")
        {
            spelling = target;
            node = binding.Node;
        }
        int split = spelling.LastIndexOf("::", StringComparison.Ordinal);
        return split > 0 && spelling.AsSpan(split + 2).SequenceEqual(name) && StandardQualifiedName(node, spelling[..split], name);
    }

    internal bool StandardQualifiedName(int node, string qualifier, string name) =>
        !Macro(name, node) && !definitions.Contains("std::" + name) && StandardNamespace(node, qualifier);

    private bool StandardNamespace(int node, string qualifier)
    {
        for (int depth = 0; depth < 6; depth++)
        {
            bool absolute = qualifier.StartsWith("::", StringComparison.Ordinal);
            string name = absolute ? qualifier[2..] : qualifier;
            if (!Identifier(name) || Macro(name, node)) return false;
            var binding = absolute ? InScope(0, name, tree[node].Start) : Lookup(node, name);
            if (name == "std" && binding is null or { Namespace: true, Target: "std" }) return true;
            if (binding is not { Namespace: true, Target: {} target }) return false;
            qualifier = target;
            node = binding.Node;
        }
        return false;
    }

    internal bool CopyTarget(int call, string spelling, Dictionary<string, NativeCopyEffect?> visible, out NativeCopyEffect? effect)
    {
        effect = null;
        if (spelling.Length == 0 || !spelling.Split("::", StringSplitOptions.RemoveEmptyEntries).All(Identifier)) return false;
        if (Ancestors(call).Any(n => Kind(n) is "class_specifier" or "struct_specifier")) return false;
        if (spelling.StartsWith("::", StringComparison.Ordinal)) return visible.TryGetValue(spelling[2..], out effect);
        if (Macro(spelling, call) || Lookup(call, spelling) is {} binding && Kind(binding.Node) != "function_definition" ||
            Ancestors(call).Where(n => Kind(n) == "function_definition").Select(n => FunctionName(Field(n, "declarator")))
                .Any(n => n?.Contains("::", StringComparison.Ordinal) == true)) return false;
        foreach (var prefix in Prefixes(NamespacePath(call)))
            if (visible.TryGetValue(Qualify(prefix, spelling), out effect)) return true;
        return false;
    }

    public string? CallName(int call, int callee)
    {
        EnsureIndexed();
        string name = Compact(callee);
        if (Identifier(name))
        {
            if (Arity(name) == 0 && !aliases.Contains(name)) return null;
            if (Lookup(call, name) is not { Local: true, Target: not null })
            {
                foreach (int scope in Ancestors(call))
                {
                    if (imports.TryGetValue(scope, out var namespaces) && namespaces.Any(pair =>
                        pair.Value <= tree[call].Start && definitions.Contains(Qualify(pair.Key, name)))) return null;
                    if (Kind(scope) is ("class_specifier" or "struct_specifier") &&
                        Children(scope).Any(i => Kind(i) == "base_class_clause")) return null;
                }
                if (Prefixes(NamespacePath(call)).Any(prefix => definitions.Contains(Qualify(prefix, name)))) return null;
            }
        }
        return Resolve(call, name, 0);
    }

    private string? Resolve(int node, string text, int depth)
    {
        if (depth > 4) return null;
        int split = text.LastIndexOf("::", StringComparison.Ordinal);
        if (split < 0)
        {
            if (!Identifier(text) || Macro(text, node)) return null;
            if (Lookup(node, text) is {} binding)
                return binding is { Namespace: false, Target: {} target } && target.Contains("::", StringComparison.Ordinal)
                    ? Resolve(node, target, depth + 1) : null;
            return Arity(text) > 0 ? text : null;
        }
        string name = text[(split + 2)..];
        string prefix = text[..split];
        if (prefix.StartsWith("::", StringComparison.Ordinal)) prefix = prefix[2..];
        if (Arity(name) == 0 || Macro(name, node) || Macro(prefix, node)) return null;
        if (prefix.Length == 0)
        {
            if (InScope(0, name, tree[node].Start) is {} global)
                return global.Target != null ? Resolve(node, global.Target, depth + 1) : null;
            return definitions.Contains(name) ? null : name;
        }
        if (prefix == "std")
        {
            if (definitions.Contains("std::" + name)) return null;
            var binding = text.StartsWith("::", StringComparison.Ordinal) ? InScope(0, prefix, tree[node].Start) : Lookup(node, prefix);
            return binding == null || binding is { Namespace: true, Target: "std" } ? name : null;
        }
        return Lookup(node, prefix) is { Namespace: true, Target: {} ns } ? Resolve(node, Qualify(ns, name), depth + 1) : null;
    }
}
