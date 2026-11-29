using System.Text;
using AstGrep;

namespace Mehscan;

internal sealed partial class RustDocument(SourceFile file, SourceText source, SyntaxTree tree, bool includeTests)
{
    private const int BindingDepth = 8;
    private sealed record Binding(int Name, int Site, int Scope, int Type, int Value);
    private sealed record Import(string Path, int Scope);
    private readonly Dictionary<string, List<Binding>> bindings = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<Import>> imports = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<int>> declarations = new(StringComparer.Ordinal);
    private readonly Dictionary<int, Availability> availability = [];
    private readonly List<int> writes = [];
    private readonly Dictionary<string, List<int>> valueChanges = new(StringComparer.Ordinal);
    private readonly List<int> calls = [];
    private readonly Dictionary<int, Call> callSites = [];
    private readonly Dictionary<int, string> receiverTypes = [];
    private readonly List<int> patterns = [];
    private readonly List<int> functions = [];
    private bool ironPrelude;

    internal string Path => file.Relative;

    private string Kind(int n) => n < 0 ? "" : tree.KindName(n);
    private int Field(int n, string role) => tree.Field(n, role);
    private string Text(int n) => n < 0 ? "" : Encoding.UTF8.GetString(tree.Text(n));
    private Location Location(int n) => source.Locate(tree[n].Start, tree[n].End);
    private string Named(int n, string role) => Text(Field(n, role));
    private IEnumerable<int> Children(int n) => tree.Children(n).Where(i => tree[i].Named && !tree[i].Extra);
    private bool Inside(int n, int parent) => n >= parent && n < tree[parent].Next;
    private int Parent(int n) => n < 0 ? -1 : tree[n].Parent;
    private int Ancestor(int n, string kind) => tree.Ancestors(n).FirstOrDefault(a => Kind(a) == kind, -1);
    private int Scope(int n) => tree.Ancestors(n).First(a => Kind(a) is "source_file" or "block" or "declaration_list" or "match_arm");
    private int Function(int n) => tree.Ancestors(n).FirstOrDefault(a => Kind(a) is "function_item" or "closure_expression", -1);
    private bool WellFormed(int n) => n >= 0 && !tree[n].HasError && !tree[n].Missing &&
        !tree.Ancestors(n).Any(i => tree[i].Kind == ushort.MaxValue);
    private bool Admitted(int n) => WellFormed(n) && Available(n).State != "excluded";

    private readonly record struct Call(int Node, int Function, int Receiver, string Method, int[] Arguments, int TypeArguments = -1)
    {
        public int Arg(int index) => Arguments != null && index < Arguments.Length ? Arguments[index] : -1;
    }

    private Call Site(int n)
    {
        if (Kind(n) != "call_expression") return new(n, -1, -1, "", []);
        if (callSites.TryGetValue(n, out var existing)) return existing;
        int function = Field(n, "function");
        int typeArguments = -1;
        if (Kind(function) == "generic_function")
        {
            typeArguments = Field(function, "type_arguments");
            function = Field(function, "function");
        }
        int receiver = Kind(function) == "field_expression" ? Field(function, "value") : -1;
        string method = receiver >= 0 ? Named(function, "field") : Kind(function) == "scoped_identifier" ? Named(function, "name") : Text(function);
        var call = new Call(n, function, receiver, method, Children(Field(n, "arguments")).ToArray(), typeArguments);
        callSites.Add(n, call);
        return call;
    }

    private string CallPath(Call call)
    {
        string observed = Text(call.Function);
        return call.Function < 0 ? "" : Canonical(call.Node,
            observed.Contains('<') ? FunctionPath(call.Function, 0) : observed);
    }

    private string FunctionPath(int n, int depth)
    {
        if (depth >= BindingDepth) return Text(n);
        if (Kind(n) == "generic_type") return FunctionPath(Field(n, "type"), depth + 1);
        if (Kind(n) != "scoped_identifier") return Text(n);
        int path = Field(n, "path");
        return path < 0 ? Text(n) : FunctionPath(path, depth + 1) + "::" + Named(n, "name");
    }

    internal void Index()
    {
        IndexAttributes();
        for (int n = 1; n < tree.Count; n++)
        {
            if (tree[n].Missing || !tree[n].Named || Available(n).State == "excluded") continue;
            switch (Kind(n))
            {
                case "use_declaration" when WellFormed(n):
                    IndexUse(Field(n, "argument"), "", Scope(n));
                    break;
                case "function_item":
                    functions.Add(n);
                    Add(declarations, Named(n, "name"), n);
                    break;
                case "struct_item" or "enum_item" or "trait_item" or "type_item" or "mod_item" or "extern_crate_declaration" or "macro_definition":
                    Add(declarations, Named(n, "name"), n);
                    break;
                case "parameter":
                    int function = Function(n);
                    if (function >= 0) BindPattern(Field(n, "pattern"), n, function, Field(n, "type"), -1);
                    break;
                case "const_item" or "static_item":
                    BindPattern(Field(n, "name"), n, Scope(n), Field(n, "type"), Field(n, "value"));
                    break;
                case "let_declaration":
                    BindPattern(Field(n, "pattern"), n, Scope(n), Field(n, "type"), Field(n, "value"));
                    break;
                case "for_expression":
                    int body = Field(n, "body");
                    if (body >= 0) BindPattern(Field(n, "pattern"), n, body, -1, Field(n, "value"));
                    break;
                case "assignment_expression" or "compound_assignment_expr":
                    writes.Add(n);
                    RecordValueChange(Field(n, "left"));
                    break;
                case "reference_expression" when Children(n).Any(i => Kind(i) == "mutable_specifier"):
                    RecordValueChange(Field(n, "value"));
                    break;
                case "call_expression" when WellFormed(n):
                    calls.Add(n);
                    break;
                case "tuple_struct_pattern" when WellFormed(n):
                    patterns.Add(n);
                    break;
                case "closure_parameters":
                    foreach (int p in Children(n))
                        if (Kind(p) == "identifier") BindPattern(p, p, Parent(n), -1, -1);
                    break;
            }
        }
    }

    private static void Add<T>(Dictionary<string, List<T>> index, string name, T entry)
    {
        if (name.Length == 0) return;
        if (!index.TryGetValue(name, out var values)) index.Add(name, values = []);
        values.Add(entry);
    }

    private void BindPattern(int pattern, int site, int scope, int type, int value, int depth = 0)
    {
        if (depth >= BindingDepth) return;
        switch (Kind(pattern))
        {
            case "identifier":
                Add(bindings, Text(pattern), new(pattern, site, scope, type, value));
                break;
            case "mut_pattern" or "ref_pattern" or "reference_pattern":
                BindPattern(Children(pattern).LastOrDefault(-1), site, scope, type, value, depth + 1);
                break;
            case "tuple_struct_pattern":
                foreach (int child in Children(pattern))
                    if (child != Field(pattern, "type")) BindPattern(child, site, scope, -1, -1, depth + 1);
                break;
            case "tuple_pattern" or "slice_pattern":
                foreach (int child in Children(pattern)) BindPattern(child, site, scope, -1, -1, depth + 1);
                break;
        }
    }

    private void IndexUse(int n, string prefix, int scope, int depth = 0)
    {
        if (depth >= BindingDepth) return;
        string path;
        switch (Kind(n))
        {
            case "scoped_use_list":
                IndexUse(Field(n, "list"), Join(prefix, Text(Field(n, "path"))), scope, depth + 1);
                break;
            case "use_list":
                foreach (int child in Children(n)) IndexUse(child, prefix, scope, depth + 1);
                break;
            case "use_as_clause":
                Add(imports, Named(n, "alias"), new(Join(prefix, Named(n, "path")), scope));
                break;
            case "use_wildcard":
                ironPrelude |= scope == 0 && Join(prefix, Compact(Text(n))) == "iron::prelude::*";
                break;
            case "self":
                path = prefix;
                Add(imports, LastSegment(path), new(path, scope));
                break;
            case "identifier" or "scoped_identifier" or "crate" or "super":
                path = Join(prefix, Text(n));
                Add(imports, LastSegment(path), new(path, scope));
                break;
        }
    }

    private static string Join(string prefix, string suffix) => prefix.Length == 0 ? Compact(suffix) : prefix + "::" + Compact(suffix);
    private static string LastSegment(string s) => s[(s.LastIndexOf("::", StringComparison.Ordinal) is int i && i >= 0 ? i + 2 : 0)..];
    private static string Compact(string s) => s.AsSpan().IndexOfAny(" \t\n\r") < 0 ? s : string.Concat(s.Where(c => !char.IsWhiteSpace(c)));

    private Binding? Lookup(int use, string name)
    {
        if (!bindings.TryGetValue(name, out var values)) return null;
        Binding? result = null;
        foreach (var binding in values)
        {
            if (!Inside(use, binding.Scope) ||
                (Kind(binding.Site) != "for_expression" && tree[binding.Site].End > tree[use].Start)) continue;
            if (result == null || binding.Scope > result.Scope || binding.Scope == result.Scope && binding.Name > result.Name)
                result = binding;
        }
        return result;
    }

    private bool IsHidden(int use, string name, bool localValue)
    {
        if (localValue && Lookup(use, name) != null) return true;
        if (!declarations.TryGetValue(name, out var items)) return false;
        int module = ModuleScope(use);
        return items.Any(n => Scope(n) >= module && Inside(use, Scope(n)));
    }

    private int ModuleScope(int n)
    {
        int module = Ancestor(n, "mod_item");
        return module < 0 || Field(module, "body") is not (>= 0 and var body) || !Inside(n, body) ? 0 : body;
    }

    private string Canonical(int use, string observed, bool localValue = true)
    {
        string path = Compact(observed);
        if (path.StartsWith("::", StringComparison.Ordinal)) return path[2..];
        int separator = path.IndexOf("::", StringComparison.Ordinal);
        string first = separator < 0 ? path : path[..separator];
        int scope = -1;
        string? imported = null;
        if (imports.TryGetValue(first, out var candidates))
        {
            int module = ModuleScope(use);
            foreach (var candidate in candidates)
            {
                if (!Inside(use, candidate.Scope) || candidate.Scope < module || candidate.Scope < scope) continue;
                if (candidate.Scope > scope) { scope = candidate.Scope; imported = candidate.Path; }
                else if (imported != candidate.Path) imported = null;
            }
        }
        if (localValue && Lookup(use, first) != null) return "";
        if (scope >= 0) return imported == null ? "" : imported + (separator < 0 ? "" : path[separator..]);
        return IsHidden(use, first, localValue: false) ? "" : path;
    }

    private int Unwrap(int n)
    {
        while (Kind(n) is "reference_expression" or "parenthesized_expression" or "try_expression" or "await_expression" or "type_cast_expression")
        {
            int value = Field(n, "value");
            n = value >= 0 ? value : Children(n).FirstOrDefault(-1);
        }
        return n;
    }

    private string DeclaredType(int n, int depth = 0)
    {
        if (depth >= BindingDepth || n < 0) return "";
        if (Kind(n) is "reference_type" or "pointer_type") return DeclaredType(Field(n, "type"), depth + 1);
        int baseType = Kind(n) == "generic_type" ? Field(n, "type") : n;
        string observed = Text(baseType);
        string canonical = Canonical(baseType, observed, localValue: false);
        if (canonical == "Vec" && PreludeVec(n)) return "std::vec::Vec";
        if (canonical is "actix_web::web::Data" or "std::sync::Arc" or "alloc::sync::Arc" or "std::boxed::Box" or "alloc::boxed::Box" or "std::rc::Rc")
            return DeclaredType(FirstTypeArgument(n), depth + 1);
        return canonical.Length == 0 && Kind(baseType) == "type_identifier" ? observed : canonical;
    }

    private int FirstTypeArgument(int n) =>
        Children(Field(n, "type_arguments")).FirstOrDefault(i => Kind(i) is not ("lifetime" or "type_binding"), -1);

    private void RecordValueChange(int n)
    {
        n = Unwrap(n);
        if (Kind(n) == "identifier") Add(valueChanges, Text(n), n);
    }

    private bool Stable(Binding binding, int use)
    {
        string name = Text(binding.Name);
        return !valueChanges.TryGetValue(name, out var changes) ||
            !changes.Any(n => tree[n].Start >= tree[binding.Site].End && n < use && Lookup(n, name) == binding);
    }

    private string Type(int expression, int depth = 0)
    {
        if (depth >= BindingDepth) return "";
        int n = Unwrap(expression);
        if (n < 0) return "";
        if (receiverTypes.TryGetValue(n, out string? resolved)) return resolved;
        string type = InferType(n, depth);
        if (depth == 0) receiverTypes[n] = type;
        return type;
    }

    private string InferType(int n, int depth)
    {
        if (Kind(n) == "identifier")
        {
            if (Lookup(n, Text(n)) is not {} binding || !Stable(binding, n)) return "";
            if (binding.Type >= 0) return DeclaredType(binding.Type);
            string type = Type(binding.Value, depth + 1);
            if (Kind(binding.Site) == "for_expression") return type == "tar::Entries" ? "tar::Entry" : "";
            return type;
        }
        if (Kind(n) == "struct_expression") return DeclaredType(Field(n, "name"));
        if (Kind(n) == "field_expression") return FieldType(n, depth + 1);
        if (Kind(n) != "call_expression") return "";
        var call = Site(n);
        if (call.Receiver >= 0)
        {
            if (call.Method is "unwrap" or "unwrap_or_else" or "expect" or "ok_or" or "ok_or_else" or "clone" or "as_ref" or "as_mut" or "to_owned" or "map_err")
                return Type(call.Receiver, depth + 1);
            string receiver = Type(call.Receiver, depth + 1);
            return (receiver, call.Method) switch
            {
                ("reqwest::ClientBuilder", "build") => "reqwest::Client",
                ("reqwest::blocking::ClientBuilder", "build") => "reqwest::blocking::Client",
                ("std::path::Path" or "std::path::PathBuf", "join" or "canonicalize" or "to_path_buf") => "std::path::PathBuf",
                ("std::path::PathBuf", "as_path") => "std::path::Path",
                ("std::vec::Vec" or "alloc::vec::Vec", "pop" or "first" or "last") => DeclaredType(FirstTypeArgument(LocalTypeNode(call.Receiver))),
                ("actix_web::HttpRequest" or "actix_web::dev::ServiceRequest", "app_data") =>
                    DeclaredType(Children(call.TypeArguments).FirstOrDefault(-1)),
                ("actix_web::dev::ServiceRequest" or "actix_web::dev::ServiceResponse", "request") => "actix_web::HttpRequest",
                ("tar::Archive", "entries") => "tar::Entries",
                ("zip::ZipArchive" or "zip::read::ZipArchive", "by_index" or "by_name" or "by_index_raw" or "by_name_raw") => "zip::read::ZipFile",
                ("http::Request" or "reqwest::Request", "headers") => "http::HeaderMap",
                ("std::fs::OpenOptions", "open") => "std::fs::File",
                ("mongodb::Database", "collection") => "mongodb::Collection",
                ("mongodb::sync::Database", "collection") => "mongodb::sync::Collection",
                ("mongodb::Client", "database") => "mongodb::Database",
                ("mongodb::sync::Client", "database") => "mongodb::sync::Database",
                _ => ""
            };
        }
        string canonical = CallPath(call);
        return canonical switch
        {
            "Vec::new" or "Vec::with_capacity" when PreludeVec(n) => "std::vec::Vec",
            "std::fs::File::options" => "std::fs::OpenOptions",
            "reqwest::Client::builder" => "reqwest::ClientBuilder",
            "reqwest::blocking::Client::builder" => "reqwest::blocking::ClientBuilder",
            "std::fs::File::open" or "std::fs::File::create" => "std::fs::File",
            "postgres::Client::connect" => "postgres::Client",
            "tar::Archive::new" => "tar::Archive",
            "zip::ZipArchive::new" or "zip::read::ZipArchive::new" => "zip::ZipArchive",
            "jsonwebtoken::Validation::new" => "jsonwebtoken::Validation",
            "rusqlite::Connection::open" or "rusqlite::Connection::open_in_memory" => "rusqlite::Connection",
            "url::Url::parse" => "url::Url",
            "std::fs::canonicalize" or "std::path::PathBuf::from" => "std::path::PathBuf",
            "std::path::Path::new" => "std::path::Path",
            _ when call.Method is "new" or "default" && canonical.EndsWith("::" + call.Method, StringComparison.Ordinal) =>
                canonical[..^(call.Method.Length + 2)],
            _ => ReturnType(call, canonical)
        };
    }

    private string ReturnType(Call call, string canonical)
    {
        int local = FindFunction(call);
        if (local >= 0) return ReturnType(Field(local, "return_type"));
        return project.Resolve(this, call.Node, canonical, "function_item") is {} target ?
            target.Document.ReturnType(target.Document.Field(target.Node, "return_type")) : "";
    }

    private string ReturnType(int n)
    {
        string type = DeclaredType(n);
        return type is "Option" or "std::option::Option" or "core::option::Option" or "Result" or "std::result::Result" or "core::result::Result" ?
            DeclaredType(FirstTypeArgument(n)) : type;
    }

    private int FindFunction(Call call)
    {
        string name = Text(call.Function);
        if (!declarations.TryGetValue(name, out var items) || Lookup(call.Node, name) != null) return -1;
        int target = -1, scope = -1;
        foreach (int n in items)
        {
            if (Kind(n) != "function_item" || !Inside(call.Node, Scope(n)) || Scope(n) < scope || Scope(n) < ModuleScope(call.Node)) continue;
            if (Scope(n) == scope) { target = -1; continue; }
            scope = Scope(n);
            target = n;
        }
        return target;
    }

    private string FieldType(int n, int depth)
    {
        int receiver = Field(n, "value");
        int impl = Text(receiver) == "self" ? Ancestor(n, "impl_item") : -1;
        string owner = impl >= 0 ? DeclaredType(Field(impl, "type")) : Type(receiver, depth);
        string field = Named(n, "field");
        int target = -1;
        if (declarations.TryGetValue(owner, out var items))
        {
            foreach (int item in items)
            {
                if (Kind(item) != "struct_item" || !Inside(n, Scope(item))) continue;
                if (target >= 0) return "";
                target = item;
            }
        }
        if (target >= 0) return MemberType(target, field);
        return project.Resolve(this, n, owner, "struct_item") is {} record ? record.Document.MemberType(record.Node, field) : "";
    }

    private string MemberType(int owner, string field)
    {
        foreach (int member in Children(Field(owner, "body")))
            if (Named(member, "name") == field) return DeclaredType(Field(member, "type"));
        return "";
    }

}
