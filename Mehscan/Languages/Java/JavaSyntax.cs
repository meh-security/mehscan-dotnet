using System.Collections.Frozen;
using System.Text;
using AstGrep;

namespace Mehscan;

internal sealed partial class JavaDocument
{
    internal static bool TypeDeclaration(string kind) => kind is "class_declaration" or "interface_declaration" or "enum_declaration" or "record_declaration" or "annotation_type_declaration";
    private static bool MethodDeclaration(string kind) => kind is "method_declaration" or "constructor_declaration" or "compact_constructor_declaration";
    private static bool LexicalScope(string kind) => kind is "block" or "for_statement" or "enhanced_for_statement" or "switch_block" or "try_with_resources_statement" or "catch_clause" or "lambda_expression";

    private readonly SyntaxTree tree;
    private readonly SourceText source;
    internal string Path { get; }
    internal string Package { get; } = "";
    internal HashSet<string> DeclaredTypes { get; } = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<int>> nestedTypes = new(StringComparer.Ordinal);
    private readonly HashSet<string> localTypeNames = new(StringComparer.Ordinal);
    private readonly HashSet<string> imports = new(StringComparer.Ordinal);
    private readonly List<string> wildcardImports = [];
    private readonly HashSet<string> staticImports = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<Binding>> bindings = new(StringComparer.Ordinal);
    private readonly Dictionary<int, List<int>> writes = [];
    private readonly List<int> methods = [];
    private readonly List<int> operations = [];
    private readonly Dictionary<int, string> operationNames = [];

    private sealed record Binding(int Name, int Scope, int Type, int Value, bool IsField, int VisibleFrom);

    internal JavaDocument(string path, SyntaxTree tree, SourceText source)
    {
        Path = path;
        this.tree = tree;
        this.source = source;
        List<int> assignments = [];
        for (int n = 1; n < tree.Count; n++)
        {
            string kind = Kind(n);
            switch (kind)
            {
                case "package_declaration":
                    Package = Text(Named(n).FirstOrDefault(-1));
                    break;
                case "import_declaration":
                    var import = Text(n).AsSpan()[6..].Trim().TrimEnd(';').TrimEnd();
                    if (import.StartsWith("static ", StringComparison.Ordinal)) staticImports.Add(import[7..].TrimStart().ToString());
                    else if (import.EndsWith(".*", StringComparison.Ordinal)) wildcardImports.Add(import[..^2].ToString());
                    else imports.Add(import.ToString());
                    break;
                case "method_declaration" or "constructor_declaration" or "compact_constructor_declaration":
                    methods.Add(n);
                    break;
                case "method_invocation" or "object_creation_expression":
                    operations.Add(n);
                    if (kind == "method_invocation") operationNames.Add(n, FieldText(n, "name"));
                    break;
                case "formal_parameter" or "catch_formal_parameter" or "spread_parameter" or "enhanced_for_statement" or "resource":
                    Declare(n, Field(n, "type"), Kind(n) == "enhanced_for_statement" ? Field(n, "body") : Ancestor(n, k => MethodDeclaration(k) || k is "lambda_expression" or "catch_clause" or "try_with_resources_statement"));
                    break;
                case "lambda_expression" when Field(n, "parameters") is int parameters && parameters >= 0:
                    if (Kind(parameters) == "identifier") DeclareInferredParameter(n, parameters);
                    else if (Kind(parameters) == "inferred_parameters")
                        foreach (int parameter in Named(parameters)) DeclareInferredParameter(n, parameter);
                    break;
                case "instanceof_expression":
                    RecordSqlShadow(n, Field(n, "name"));
                    DeclareInstancePattern(n);
                    break;
                case "type_pattern" or "record_pattern_component":
                    RecordSqlShadow(n, Field(n, "name"));
                    RecordSqlShadow(n, Named(n).LastOrDefault(-1));
                    break;
                case "variable_declarator":
                    int parent = tree[n].Parent;
                    bool field = Kind(parent) is "field_declaration" or "constant_declaration";
                    Declare(n, Field(parent, "type"), field ? Ancestor(n, TypeDeclaration) : Ancestor(n, LexicalScope), field);
                    break;
                case "assignment_expression" or "update_expression":
                    assignments.Add(n);
                    break;
                default:
                    if (TypeDeclaration(kind) && Field(n, "name") is int name && name >= 0)
                    {
                        string spelling = Text(name);
                        if (tree[n].Parent == 0) DeclaredTypes.Add(spelling);
                        else if (Ancestor(n, TypeDeclaration) is int container && container >= 0)
                        {
                            if (Kind(tree[n].Parent) is not ("class_body" or "interface_body" or "enum_body_declarations" or "annotation_type_body"))
                                localTypeNames.Add(spelling);
                            if (!nestedTypes.TryGetValue(spelling, out var owners)) nestedTypes.Add(spelling, owners = []);
                            owners.Add(container);
                        }
                    }
                    break;
            }
        }
        foreach (int n in assignments)
        {
            int target = Kind(n) == "update_expression" ? Named(n).FirstOrDefault(-1) : Field(n, "left");
            if (Lookup(target) is not {} binding) continue;
            if (!writes.TryGetValue(binding.Name, out var sites)) writes.Add(binding.Name, sites = []);
            sites.Add(n);
        }
    }

    private void Declare(int node, int type, int scope, bool field = false, int visibleFrom = -1)
        => DeclareName(Field(node, "name"), type, scope, Field(node, "value"), field, visibleFrom);

    private void DeclareInferredParameter(int lambda, int name)
    {
        RecordSqlShadow(lambda, name);
        if (Kind(name) == "identifier") DeclareName(name, -1, lambda, -1);
    }

    private int SingleInferredParameter(int lambda)
    {
        int parameters = Field(lambda, "parameters");
        return Kind(parameters) == "identifier" ? parameters :
            Kind(parameters) == "inferred_parameters" && Named(parameters).Take(2).ToArray() is [int single] ? single : -1;
    }

    private void DeclareName(int name, int type, int scope, int value, bool field = false, int visibleFrom = -1)
    {
        if (name < 0 || scope < 0) return;
        string spelling = Text(name);
        if (!bindings.TryGetValue(spelling, out var declarations)) bindings.Add(spelling, declarations = []);
        declarations.Add(new(name, scope, type, value, field, visibleFrom < 0 ? name + 1 : visibleFrom));
    }

    private void DeclareInstancePattern(int pattern)
    {
        int type = Field(pattern, "right");
        if (type < 0 || Field(pattern, "name") < 0) return;
        int branch = Ancestor(pattern, kind => kind == "if_statement");
        if (branch < 0) return;
        int condition = Unwrap(Field(branch, "condition"));
        int consequence = Field(branch, "consequence");
        if (condition == pattern)
            Declare(pattern, type, consequence);
        else if (Kind(condition) == "unary_expression" && FieldText(condition, "operator") == "!" &&
            Unwrap(Field(condition, "operand")) == pattern && Exits(consequence) && Field(branch, "alternative") < 0 &&
            Kind(tree[branch].Parent) == "block")
            Declare(pattern, type, tree[branch].Parent, visibleFrom: tree[branch].Next);
    }

    private Binding? Lookup(int use)
    {
        bool field = Kind(use) == "field_access" && Text(Field(use, "object")) == "this";
        int name = field ? Field(use, "field") : use;
        if (Kind(name) != "identifier" || !bindings.TryGetValue(Text(name), out var declarations)) return null;
        Binding? best = null;
        for (int i = declarations.Count - 1; i >= 0; i--)
        {
            var candidate = declarations[i];
            if (field && !candidate.IsField || !candidate.IsField && candidate.VisibleFrom > use || !Contains(candidate.Scope, use)) continue;
            if (best == null || candidate.Scope > best.Scope) best = candidate;
        }
        return best;
    }

    private string Kind(int n) => n >= 0 ? tree.KindName(n) : "";
    private string Text(int n) => n >= 0 ? Encoding.UTF8.GetString(tree.Text(n)) : "";
    private int Field(int n, string name) => tree.Field(n, name);
    private string FieldText(int n, string name) => Text(Field(n, name));
    private IEnumerable<int> Named(int n) => tree.Children(n).Where(c => tree[c].Named && !tree[c].Extra);
    private int Ancestor(int n, Func<string, bool> test) => tree.Ancestors(n).FirstOrDefault(i => test(Kind(i)), -1);
    private bool Contains(int container, int n) => container >= 0 && container <= n && n < tree[container].Next;
    private bool HasModifier(int declaration, string modifier)
    {
        int modifiers = Named(declaration).FirstOrDefault(n => Kind(n) == "modifiers", -1);
        return tree.Children(modifiers).Any(n => Kind(n) == modifier);
    }

    private int Method(int n) => Ancestor(n, MethodDeclaration);
    private IEnumerable<int> OperationsInMethod(int method)
    {
        if (method < 0) yield break;
        int start = ~operations.BinarySearch(method);
        for (int i = start; i < operations.Count && operations[i] < tree[method].Next; i++)
            if (Method(operations[i]) == method) yield return operations[i];
    }

    private string? Enclosing(int n) => Method(n) is int method && method >= 0 ? FieldText(method, "name") : null;
    private int Receiver(int n) => Field(n, "object");
    private string Operation(int n) => operationNames.GetValueOrDefault(n) ?? "";
    private int[] Args(int n) => Named(Field(n, "arguments")).ToArray();
    private SourceMatch Capture(int n) => source.Match(tree[n].Start, tree[n].End);
    private Location Location(int n) => source.Locate(tree[n].Start, tree[n].End);
    private bool Valid(int n) => n >= 0 && !tree[n].HasError && !tree[n].Missing &&
        (!tree[0].HasError || !tree.Ancestors(n).Any(parent => tree[parent].Kind == ushort.MaxValue));

    private int At(int start, int end)
    {
        int lo = 0, hi = tree.Count;
        while (lo < hi)
        {
            int mid = lo + (hi - lo) / 2;
            if (tree[mid].Start < start) lo = mid + 1;
            else hi = mid;
        }
        for (int n = lo; n < tree.Count && tree[n].Start == start; n++)
            if (tree[n].Named && tree[n].End == end) return n;
        return -1;
    }

    private int Unwrap(int n)
    {
        while (true)
        {
            switch (Kind(n))
            {
                case "parenthesized_expression": n = Named(n).FirstOrDefault(-1); break;
                case "cast_expression": n = Field(n, "value"); break;
                default: return n;
            }
        }
    }

    private bool DeclaresAt(string name, int use) => DeclaredTypes.Contains(name) ||
        use >= 0 && nestedTypes.TryGetValue(name, out var owners) && owners.Any(owner => Contains(owner, use));

    private bool Imported(string canonical, string shortName, int use, FrozenSet<(string Package, string Name)>? names)
    {
        if (DeclaresAt(shortName, use)) return false;
        int separator = canonical.LastIndexOf('.');
        string package = canonical[..separator];
        if (imports.Contains(canonical)) return true;
        if (names?.Contains((Package, shortName)) ?? project.ContainsType(Package, shortName)) return false;
        if (imports.Any(import => import.AsSpan(import.LastIndexOf('.') + 1).SequenceEqual(shortName))) return false;
        return package == "java.lang" || wildcardImports.Contains(package);
    }

    private static string ShortName(string canonical) => canonical[(canonical.LastIndexOf('.') + 1)..];

    private bool TypeMatches(string observed, string canonical, int use = -1, FrozenSet<(string Package, string Name)>? names = null)
    {
        int generic = observed.IndexOf('<');
        if (generic >= 0) observed = observed[..generic].TrimEnd();
        if (observed == canonical) return true;
        if (observed == ShortName(canonical)) return Imported(canonical, observed, use, names);
        int dot = observed.IndexOf('.');
        return dot >= 0 && canonical.EndsWith("." + observed, StringComparison.Ordinal) &&
            Imported(canonical[..^(observed.Length - dot)], observed[..dot], use, names);
    }

    private bool StaticCall(int call, string canonical)
    {
        int owner = Receiver(call);
        string type = Text(owner);
        if (owner >= 0) return Lookup(owner) == null && TypeMatches(type, canonical, call);
        string name = Operation(call);
        return !methods.Any(m => FieldText(m, "name") == name) &&
            (staticImports.Contains(canonical + "." + name) || staticImports.Contains(canonical + ".*"));
    }

    private bool Instance(int receiver, string canonical, int depth = 0)
    {
        if (depth >= 5) return false;
        return Kind(receiver) switch
        {
            "object_creation_expression" or "cast_expression" => TypeMatches(FieldText(receiver, "type"), canonical, receiver),
            "parenthesized_expression" => Instance(Unwrap(receiver), canonical, depth + 1),
            "identifier" or "field_access" => Lookup(receiver) is {} binding &&
                (TypeMatches(Text(binding.Type), canonical, binding.Type) || Text(binding.Type) == "var" && Stable(binding, receiver) && Instance(binding.Value, canonical, depth + 1)),
            "method_invocation" => FactoryType(receiver, canonical, depth + 1),
            _ => false
        };
    }

    private bool Stable(Binding binding, int use) => binding.Value >= 0 && binding.Value < use &&
        !writes.GetValueOrDefault(binding.Name, []).Any(write => write < use);

    private bool FactoryType(int call, string canonical, int depth) => (canonical, Operation(call)) switch
    {
        ("java.lang.Runtime", "getRuntime") => StaticCall(call, canonical),
        ("java.sql.Statement", "createStatement") or ("java.sql.PreparedStatement", "prepareStatement") or ("java.sql.CallableStatement", "prepareCall") =>
            Jdbc(Receiver(call), "Connection", depth),
        ("java.nio.file.Path", "of") => StaticCall(call, canonical),
        ("java.nio.file.Path", "get") => StaticCall(call, "java.nio.file.Paths"),
        ("java.nio.file.Path", "resolve" or "normalize" or "toRealPath" or "toAbsolutePath") => Instance(Receiver(call), canonical, depth),
        ("java.io.File", "toFile") => Instance(Receiver(call), "java.nio.file.Path", depth),
        ("java.net.URI", "create") => StaticCall(call, canonical),
        ("java.net.URL", "toURL") => Instance(Receiver(call), "java.net.URI", depth),
        ("java.net.URLConnection", "openConnection") => Instance(Receiver(call), "java.net.URL", depth),
        ("java.net.http.HttpRequest.Builder", "newBuilder") => StaticCall(call, "java.net.http.HttpRequest"),
        ("java.net.http.HttpRequest.Builder", "uri" or "header" or "timeout" or "GET" or "POST" or "PUT" or "DELETE" or "method") => Instance(Receiver(call), canonical, depth),
        ("java.net.http.HttpRequest", "build") => Instance(Receiver(call), "java.net.http.HttpRequest.Builder", depth),
        ("java.net.http.HttpClient", "newHttpClient") => StaticCall(call, canonical),
        (OkHttpBuilderType, "newBuilder") => Instance(Receiver(call), "okhttp3.OkHttpClient", depth),
        (OkHttpBuilderType, "callTimeout" or "connectTimeout" or "readTimeout" or "writeTimeout" or "sslSocketFactory" or "hostnameVerifier" or
            "followRedirects" or "followSslRedirects" or "retryOnConnectionFailure" or "addInterceptor" or "addNetworkInterceptor") =>
            Instance(Receiver(call), canonical, depth),
        ("java.io.PrintWriter", "getWriter") => Servlet(Receiver(call), "HttpServletResponse"),
        ("javax.xml.parsers.DocumentBuilderFactory", "newInstance" or "newDefaultInstance") or
        ("javax.xml.parsers.SAXParserFactory", "newInstance" or "newDefaultInstance") or
        ("javax.xml.stream.XMLInputFactory", "newInstance" or "newFactory" or "newDefaultFactory") or
        ("javax.xml.transform.TransformerFactory", "newInstance" or "newDefaultInstance") => StaticCall(call, canonical),
        ("javax.xml.validation.SchemaFactory", "newInstance" or "newDefaultInstance") => StaticCall(call, canonical),
        ("javax.xml.parsers.DocumentBuilder", "newDocumentBuilder") => Instance(Receiver(call), "javax.xml.parsers.DocumentBuilderFactory", depth),
        ("javax.xml.parsers.SAXParser", "newSAXParser") => Instance(Receiver(call), "javax.xml.parsers.SAXParserFactory", depth),
        ("javax.xml.transform.Transformer", "newTransformer") => Instance(Receiver(call), "javax.xml.transform.TransformerFactory", depth),
        ("java.net.InetAddress", "getByName" or "getByAddress" or "getLocalHost") => StaticCall(call, canonical),
        ("java.util.concurrent.ThreadLocalRandom", "current") => StaticCall(call, canonical),
        _ => false
    };

    private bool Servlet(int node, string type) => type == "HttpServletRequest" ? ServletRequest(node) :
        Instance(node, "jakarta.servlet.http." + type) || Instance(node, "javax.servlet.http." + type);
}
