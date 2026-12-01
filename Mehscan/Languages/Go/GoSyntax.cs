using System.Text;
using AstGrep;

namespace Mehscan;

internal sealed partial class GoDocument(string path, string fullPath, SourceText source, SyntaxTree tree)
{
    private readonly record struct Binding(int Scope, int Name, int Declaration, int Value, int Type, int Slot);
    private readonly Dictionary<string, List<Binding>> bindings = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<int>> writes = new(StringComparer.Ordinal);
    private readonly HashSet<string> addresses = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> imports = new(StringComparer.Ordinal);
    private readonly Dictionary<int, string?> types = [];
    private readonly Dictionary<int, Call> sites = [];
    private readonly List<int> calls = [], composites = [], methods = [];
    private List<int>? fieldWrites;
    private readonly Dictionary<string, int> localTypes = new(StringComparer.Ordinal);
    private readonly List<int> packageTypes = [];
    internal Dictionary<string, List<int>> Functions { get; } = new(StringComparer.Ordinal);
    internal string Package { get; private set; } = "";
    internal string Path { get; } = path;
    internal string FullPath { get; } = fullPath;
    internal string Directory { get; } = System.IO.Path.GetDirectoryName(path) ?? "";

    private string Kind(int n) => n < 0 ? "" : tree.KindName(n);
    private string Text(int n) => n < 0 ? "" : Encoding.UTF8.GetString(tree.Text(n));
    private int Field(int n, string name) => tree.Field(n, name);
    private string Name(int n, string field) => Text(Field(n, field));
    private IEnumerable<int> Children(int n) => tree.Children(n).Where(i => tree[i].Named && !tree[i].Extra);
    private IEnumerable<int> Subtree(int n) => n < 0 ? [] : Enumerable.Range(n, tree[n].Next - n);
    private bool Contains(int n, int child) => n >= 0 && child >= n && child < tree[n].Next;
    private bool Valid(int n) => n >= 0 && !tree[n].HasError && !tree[n].Missing;
    private Location Location(int n) => source.Locate(tree[n].Start, tree[n].End);
    private SourceMatch Capture(int n) => source.Match(tree[n].Start, tree[n].End, false);
    private static bool Callable(string kind) => kind is "function_declaration" or "method_declaration" or "func_literal";
    private int Function(int n) => tree.Ancestors(n).FirstOrDefault(i => Callable(Kind(i)), -1);
    private string? Enclosing(int n) => tree.Ancestors(n).Where(i => Kind(i) is "function_declaration" or "method_declaration")
        .Select(i => Name(i, "name")).FirstOrDefault();
    private int Scope(int n) => tree.Ancestors(n).FirstOrDefault(i => Kind(i) is "block" or "if_statement" or "for_statement" or
        "expression_switch_statement" or "type_switch_statement" or "expression_case" or "type_case" or "communication_case", 0);
    private int Unwrap(int n)
    {
        while (Kind(n) == "parenthesized_expression") n = Children(n).FirstOrDefault(-1);
        return n;
    }

    private static string ImportName(string module)
    {
        if (module == "github.com/dgrijalva/jwt-go") return "jwt";
        var name = module.AsSpan(module.LastIndexOf('/') + 1);
        if (name.Length > 1 && name[0] == 'v' && int.TryParse(name[1..], out _))
        {
            var previous = module.AsSpan(0, module.LastIndexOf('/'));
            name = previous[(previous.LastIndexOf('/') + 1)..];
        }
        int version = name.LastIndexOf(".v", StringComparison.Ordinal);
        return (version > 0 && int.TryParse(name[(version + 2)..], out _) ? name[..version] : name).ToString();
    }

    internal void Index()
    {
        for (int n = 1; n < tree.Count; n++)
        {
            switch (Kind(n))
            {
                case "package_clause": Package = Text(Children(n).FirstOrDefault(-1)); break;
                case "import_spec":
                    var module = String(Field(n, "path"));
                    if (module == null) break;
                    string alias = Name(n, "name");
                    if (alias.Length == 0) alias = ImportName(module);
                    if (!imports.TryAdd(alias, module) && imports[alias] != module) imports[alias] = "";
                    break;
                case "function_declaration" or "method_declaration" or "func_literal":
                    if (Kind(n) == "method_declaration") methods.Add(n);
                    if (Kind(n) == "function_declaration" && Valid(Field(n, "name")))
                    {
                        string name = Name(n, "name");
                        if (!Functions.TryGetValue(name, out var definitions)) Functions.Add(name, definitions = []);
                        definitions.Add(n);
                    }
                    foreach (int list in new[] { Field(n, "receiver"), Field(n, "parameters"), Field(n, "result") })
                    foreach (int decl in Children(list))
                    foreach (int identifier in Children(decl).Where(i => tree.FieldName(i) == "name"))
                        Bind(identifier, n, decl, -1, Field(decl, "type"), 0);
                    break;
                case "type_spec" or "type_alias":
                    if (Scope(n) == 0) packageTypes.Add(n);
                    else
                    {
                        string type = Name(n, "name");
                        if (!localTypes.TryAdd(type, n)) localTypes[type] = -1;
                    }
                    break;
                case "unary_expression" when Name(n, "operator") == "&":
                    int addressed = Unwrap(Field(n, "operand"));
                    if (Kind(addressed) == "identifier") addresses.Add(Text(addressed));
                    else if (Kind(addressed) == "selector_expression") (fieldWrites ??= []).Add(addressed);
                    break;
                case "const_spec" or "var_spec":
                    var values = Children(Field(n, "value")).ToArray();
                    int index = 0;
                    foreach (int id in Children(n).Where(i => tree.FieldName(i) == "name"))
                    {
                        bool multi = values.Length == 1;
                        Bind(id, Scope(n), n, multi ? values[0] : index < values.Length ? values[index] : -1, Field(n, "type"), multi ? index : 0);
                        index++;
                    }
                    break;
                case "short_var_declaration" or "assignment_statement" or "range_clause" or "inc_statement" or "dec_statement":
                    IndexAssignment(n);
                    break;
                case "call_expression":
                    if (Valid(n)) calls.Add(n);
                    break;
                case "composite_literal":
                    if (Valid(n)) composites.Add(n);
                    break;
            }
        }
    }

    private void IndexAssignment(int n)
    {
        string kind = Kind(n);
        var left = Children(Field(n, "left")).ToArray();
        var right = Children(Field(n, "right")).ToArray();
        if (kind is "inc_statement" or "dec_statement") left = Children(n).ToArray();
        int scope = Scope(n);
        for (int i = 0; i < left.Length; i++)
        {
            int id = Unwrap(left[i]);
            if (Kind(id) == "selector_expression" || Kind(id) == "unary_expression" && Name(id, "operator") == "*")
                (fieldWrites ??= []).Add(id);
            if (Kind(id) != "identifier") continue;
            string name = Text(id);
            if (name == "_") continue;
            var prior = Lookup(id);
            bool declaration = kind == "short_var_declaration" || kind == "range_clause" && tree.Children(n).Any(token => Kind(token) == ":=");
            if (!declaration || prior is {} old && old.Scope == scope)
            {
                if (!writes.TryGetValue(name, out var positions)) writes.Add(name, positions = []);
                positions.Add(n);
            }
            if (declaration && (prior == null || prior.Value.Scope != scope))
                Bind(id, scope, n, kind == "range_clause" ? -1 : right.Length == 1 ? right[0] : i < right.Length ? right[i] : -1, -1,
                    right.Length == 1 ? i : 0);
        }
    }

    private void Bind(int id, int scope, int declaration, int value, int type, int slot)
    {
        string name = Text(id);
        if (name == "_") return;
        if (!bindings.TryGetValue(name, out var entries)) bindings.Add(name, entries = []);
        entries.Add(new(scope, id, declaration, value, type, slot));
    }

    private Binding? Lookup(int n)
    {
        if (Kind(n) != "identifier" || !bindings.TryGetValue(Text(n), out var entries)) return null;
        Binding? best = null;
        foreach (var binding in entries)
        {
            if (!Contains(binding.Scope, n) || binding.Scope != 0 && binding.Name >= n || Contains(binding.Declaration, n)) continue;
            if (best == null || binding.Scope > best.Value.Scope || binding.Scope == best.Value.Scope && binding.Name > best.Value.Name)
                best = binding;
        }
        return best;
    }

    private bool Stable(Binding binding, int use, bool future = false) =>
        !writes.TryGetValue(Text(binding.Name), out var changes) || !changes.Any(n => n > binding.Declaration && (future || n < use) && Contains(binding.Scope, n));

    private int Initializer(int n, bool future = false) => Lookup(n) is { Value: >= 0, Slot: 0 } b &&
        Stable(b, n, future) && !Contains(b.Value, n) &&
        !addresses.Contains(Text(b.Name)) && (!future || Kind(b.Declaration) == "const_spec" || b.Scope != 0) ? b.Value : -1;

    private string? Imported(int n)
    {
        if (Kind(n) is not ("identifier" or "package_identifier") || Lookup(n) != null) return null;
        string alias = Text(n);
        if (imports.TryGetValue(alias, out var module)) return module.Length > 0 ? module : null;
        // A module-less excerpt can omit its import block. Keep this fallback
        // bounded to standard API spellings with no declaration in the package.
        string? inferred = alias switch
        {
            "http" => "net/http", "url" => "net/url", "filepath" => "path/filepath",
            "plugin" => "plugin", "json" => "encoding/json", "gob" => "encoding/gob", "strings" => "strings",
            "template" => "html/template", "html" => "html", "tls" => "crypto/tls",
            "hmac" => "crypto/hmac", "exec" => "os/exec", "gin" => "github.com/gin-gonic/gin",
            _ => null
        };
        return inferred != null && projectContext?.UnboundExcerptName(this, alias) == true ? inferred : null;
    }

    private readonly record struct Call(int Node, int Function, int Receiver, string Method, string? Module, string? Canonical, int[] Args)
    {
        internal int Arg(int index) => (uint)index < Args.Length ? Args[index] : -1;
    }

    private Call Site(int n)
    {
        if (Kind(n) != "call_expression") return new(n, -1, -1, "", null, null, []);
        if (sites.TryGetValue(n, out var cached)) return cached;
        int fn = Field(n, "function"), receiver = Kind(fn) == "selector_expression" ? Field(fn, "operand") : -1;
        string method = receiver >= 0 ? Name(fn, "field") : Text(fn);
        string? module = Imported(receiver);
        return sites[n] = new(n, fn, receiver, method, module, module == null ? null : module + "." + method, Children(Field(n, "arguments")).ToArray());
    }

    private string? String(int n)
    {
        var kind = Kind(n);
        if (kind is not ("interpreted_string_literal" or "raw_string_literal")) return null;
        string text = Text(n);
        if (text.Length < 2) return null;
        if (kind == "raw_string_literal") return text[1..^1].Replace("\r", "", StringComparison.Ordinal);
        return text[1..^1].Replace("\\n", "\n", StringComparison.Ordinal).Replace("\\t", "\t", StringComparison.Ordinal)
            .Replace("\\r", "\r", StringComparison.Ordinal).Replace("\\\"", "\"", StringComparison.Ordinal).Replace("\\\\", "\\", StringComparison.Ordinal);
    }

    private string? DeclaredType(int n)
    {
        if (Kind(n) is "pointer_type" or "parenthesized_type") n = Children(n).FirstOrDefault(-1);
        if (Kind(n) == "qualified_type" && Imported(Field(n, "package")) is {} module) return module + "." + Name(n, "name");
        if (Kind(n) == "type_identifier")
        {
            string name = Text(n);
            if (name is "Request" or "DB" && projectContext?.UnboundExcerptName(this, name) == true)
                return name == "Request" ? "net/http.Request" : "database/sql.DB";
            return name;
        }
        if (Kind(n) is "map_type" or "struct_type" or "slice_type" or "array_type") return Text(n);
        return null;
    }

    private string? Type(int n, int depth = 0)
    {
        n = Unwrap(n);
        if (n < 0 || depth >= 7) return null;
        if (types.TryGetValue(n, out string? cached)) return cached;
        string? result = Kind(n) switch
        {
            "identifier" when Lookup(n) is {} b => DeclaredType(b.Type) ?? BindingType(b, n, depth),
            "identifier" => projectContext?.GlobalType(this, Text(n)),
            "composite_literal" or "type_conversion_expression" => DeclaredType(Field(n, "type")),
            "unary_expression" when Name(n, "operator") is "&" or "*" => Type(Field(n, "operand"), depth + 1),
            "interpreted_string_literal" or "raw_string_literal" => "string",
            "selector_expression" => SelectorType(n, depth),
            "call_expression" => CallType(Site(n), depth),
            _ => null
        };
        // Cache top-level resolutions. Nested lookups may have reached the depth cap.
        if (depth == 0) types[n] = result;
        return result;
    }

    private string? BindingType(Binding binding, int use, int depth)
    {
        // Assignment can change the value without changing the type inferred at declaration.
        if (binding.Value < 0 || Contains(binding.Value, use)) return null;
        return binding.Slot switch
        {
            0 => Type(binding.Value, depth + 1),
            1 when Site(binding.Value) is { Method: "FormFile" } site && Type(site.Receiver, depth + 1) == "net/http.Request" => "mime/multipart.FileHeader",
            _ => null
        };
    }

    private string? SelectorType(int n, int depth)
    {
        int receiver = Field(n, "operand");
        string field = Name(n, "field");
        if (Imported(receiver) == "net/http" && field == "DefaultClient") return "net/http.Client";
        string? owner = Type(receiver, depth + 1);
        if (owner != null && localTypes.TryGetValue(owner, out int declaration))
            return declaration >= 0 && declaration < n && Contains(Scope(declaration), n) && projectContext?.HasDeclaredType(this, owner) != true
                ? ReadTypeMembers(declaration).Fields.GetValueOrDefault(field) : null;
        if (owner != null && projectContext?.FieldType(this, owner, field) is {} type) return type;
        return (owner, field) switch
        {
            ("net/http.Request", "URL") => "net/url.URL",
            ("net/http.Request", "Header") => "net/http.Header",
            ("net/http.Request", "Form" or "PostForm") => "net/url.Values",
            ("net/http.Request", "Body") => "io.ReadCloser",
            ("net/http.Request", "MultipartForm") => "mime/multipart.Form",
            ("net/http.Cookie", "Value") or ("mime/multipart.FileHeader", "Filename") => "string",
            _ => null
        };
    }

    private string? CallType(Call call, int depth)
    {
        string? known = call.Canonical switch
        {
            "net/http.NewRequest" or "net/http.NewRequestWithContext" => "net/http.Request",
            "net/http.NewServeMux" => "net/http.ServeMux",
            "net/http.Post" or "net/http.Get" or "net/http.Head" => "net/http.Response",
            "net/url.Parse" or "net/url.ParseRequestURI" => "net/url.URL",
            "database/sql.Open" or "database/sql.OpenDB" => "database/sql.DB",
            "github.com/jmoiron/sqlx.Open" or "github.com/jmoiron/sqlx.Connect" or "github.com/jmoiron/sqlx.MustConnect" or "github.com/jmoiron/sqlx.NewDb" => "github.com/jmoiron/sqlx.DB",
            "gorm.io/gorm.Open" => "gorm.io/gorm.DB",
            "xorm.io/xorm.NewEngine" or "xorm.io/xorm.NewEngineWithDB" or "xorm.io/xorm.NewEngineWithParams" => "xorm.io/xorm.Engine",
            "encoding/gob.NewDecoder" => "encoding/gob.Decoder",
            GoApi.Otto + ".New" => GoApi.Otto + ".Otto",
            "crypto/md5.New" => "crypto/md5.Hash",
            "os/exec.Command" or "os/exec.CommandContext" => "os/exec.Cmd",
            "os.Open" or "os.Create" or "os.OpenFile" => "os.File",
            "github.com/dop251/goja.New" => "github.com/dop251/goja.Runtime",
            "github.com/traefik/yaegi/interp.New" => "github.com/traefik/yaegi.Interpreter",
            "github.com/gorilla/mux.NewRouter" => "github.com/gorilla/mux.Router",
            "github.com/go-chi/chi/v5.NewRouter" or "github.com/go-chi/chi.NewRouter" => "github.com/go-chi/chi.Router",
            "github.com/gin-gonic/gin.Default" or "github.com/gin-gonic/gin.New" => "github.com/gin-gonic/gin.Engine",
            "github.com/gorilla/sessions.NewCookieStore" => "github.com/gorilla/sessions.CookieStore",
            "google.golang.org/grpc.NewServer" => "google.golang.org/grpc.Server",
            "html/template.New" or "html/template.ParseFiles" or "html/template.ParseGlob" => "html/template.Template",
            "text/template.New" or "text/template.ParseFiles" or "text/template.ParseGlob" => "text/template.Template",
            "fmt.Sprintf" or "html.EscapeString" or "html/template.HTMLEscapeString" or "path/filepath.Clean" or "path/filepath.Base" => "string",
            _ => IsLdap(call.Module) && call.Method is "Dial" or "DialURL" or "DialTLS" ? GoApi.Ldap + ".Conn" :
                 IsLdap(call.Module) && call.Method == "NewSearchRequest" ? GoApi.Ldap + ".SearchRequest" :
                 Family(call.Module, GoApi.Mongo) && call.Method == "Connect" ? GoApi.Mongo + ".Client" :
                 Family(call.Module, GoApi.Pgx) && call.Method is "Connect" or "ConnectConfig" or "New" or "NewWithConfig"
                    ? GoApi.Pgx + ".Client" : null
        };
        if (known != null) return known;
        string? receiver = MethodReceiver(call, depth + 1);
        return (receiver, call.Method) switch
        {
            ("net/http.Request", "Cookie") => "net/http.Cookie",
            ("net/http.ResponseWriter", "Header") => "net/http.Header",
            ("net/url.URL", "Query") => "net/url.Values",
            ("database/sql.DB", "Begin" or "BeginTx") => "database/sql.Tx",
            ("database/sql.DB", "Conn") => "database/sql.Conn",
            ("database/sql.DB" or "database/sql.Tx" or "database/sql.Conn", "Prepare" or "PrepareContext") => "database/sql.Stmt",
            ("gorm.io/gorm.DB", "DB") => "database/sql.DB",
            ("gorm.io/gorm.DB", _) when GormChain(call.Method) => receiver,
            ("xorm.io/xorm.Engine" or "xorm.io/xorm.Session", _) when XormChain(receiver, call.Method) => "xorm.io/xorm.Session",
            ("html/template.Template" or "text/template.Template", "Parse" or "Funcs" or "Delims" or "Option" or "New" or "Clone") => receiver,
            ("github.com/gorilla/sessions.CookieStore", "Get" or "New") => "github.com/gorilla/sessions.Session",
            (_, "Database") when Family(receiver, GoApi.Mongo) => GoApi.Mongo + ".Database",
            (_, "Collection") when Family(receiver, GoApi.Mongo) => GoApi.Mongo + ".Collection",
            (_, "Search") when IsLdap(receiver) => GoApi.Ldap + ".SearchResult",
            _ => null
        };
    }

    private static bool Family(string? value, string root) => value != null && value.StartsWith(root, StringComparison.Ordinal) &&
        (value.Length == root.Length || value[root.Length] is '/' or '.');
    private static bool IsLdap(string? module) => Family(module, GoApi.Ldap) || module?.StartsWith("gopkg.in/ldap.v", StringComparison.Ordinal) == true;
    private static class GoApi
    {
        internal const string Ldap = "github.com/go-ldap/ldap";
        internal const string Mongo = "go.mongodb.org/mongo-driver";
        internal const string Pgx = "github.com/jackc/pgx";
        internal const string Otto = "github.com/robertkrimen/otto";
    }
}
