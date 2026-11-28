namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string EfFrom = "csharp-ef-legacy-from-sql-query", EfQuery = "csharp-ef-database-sql-query",
        EfExecute = "csharp-ef-legacy-execute-sql-command", CoreNamespace = "Microsoft.EntityFrameworkCore", ClassicNamespace = "System.Data.Entity";
    public static readonly string[] EfSqlRuleIds = [EfFrom, EfQuery, EfExecute];

    private const string EfEngine = "mehscan csharp-ef-model-policy 1";
    public sealed record ContextType(string Qualified, bool ShortBase, bool RequiresGlobal);
    public sealed class EfModel
    {
        public readonly Dictionary<string, ContextType?> Identities = new(StringComparer.Ordinal);
        public readonly Dictionary<string, Dictionary<string, string>> Contexts = new(StringComparer.Ordinal);
        public readonly Dictionary<string, SortedSet<string>> Sensitive = new(StringComparer.Ordinal);
        public readonly HashSet<(string Context, string Property)> CoreSets = [];
        public readonly HashSet<string> Overrides = new(StringComparer.Ordinal), Globals = new(StringComparer.Ordinal),
            Extensions = new(StringComparer.Ordinal), Types = new(StringComparer.Ordinal);
        public void Identity(string name, ContextType? type)
        {
            if (!Identities.TryAdd(name, type) && Identities[name] != type) Identities[name] = null;
        }
        public void Merge(EfModel other)
        {
            foreach (var (name, type) in other.Identities) Identity(name, type);
            foreach (var (name, properties) in other.Contexts)
            {
                if (!Contexts.TryGetValue(name, out var sets)) Contexts.Add(name, properties);
                else foreach (var pair in properties) sets[pair.Key] = pair.Value;
            }
            foreach (var (name, fields) in other.Sensitive)
            {
                if (!Sensitive.TryGetValue(name, out var current)) Sensitive.Add(name, fields);
                else current.UnionWith(fields);
            }
            CoreSets.UnionWith(other.CoreSets); Overrides.UnionWith(other.Overrides); Globals.UnionWith(other.Globals);
            Extensions.UnionWith(other.Extensions); Types.UnionWith(other.Types);
        }
    }

    private readonly List<(int Scope, string Using)> efUsings = [];
    private bool Visible(int site, string ns, EfModel model, bool alias = false)
    {
        if (alias ? model.Globals.Any(s => s.StartsWith(ns + "=", StringComparison.Ordinal)) : model.Globals.Contains(ns)) return true;
        string prefix = "using" + ns;
        foreach (var (scope, directive) in efUsings)
            if ((scope < 0 || scope <= site && site < tree[scope].Next) &&
                (alias ? directive.StartsWith(prefix + "=", StringComparison.Ordinal) : directive == prefix + ";")) return true;
        return false;
    }

    public EfModel ReadEfModel()
    {
        var model = new EfModel();
        if (tree[0].HasError) return model;
        List<int> classes = [];
        for (int n = 0; n < tree.Count; n++)
        {
            switch (Kind(n))
            {
                case "class_declaration": classes.Add(n); model.Types.Add(Name(n)); break;
                case "struct_declaration" or "record_declaration" or "interface_declaration": model.Types.Add(Name(n)); break;
                case "using_directive":
                    string directive = Compact(Text(n));
                    if (directive.StartsWith("globalusing", StringComparison.Ordinal)) model.Globals.Add(directive[11..^1]);
                    else efUsings.Add((tree.Ancestors(n).FirstOrDefault(i => Kind(i) is "namespace_declaration" or "file_scoped_namespace_declaration", -1), directive));
                    break;
                case "method_declaration":
                    int first = Parameters(n).FirstOrDefault(-1);
                    if (tree.Children(first).Any(c => tree.Text(c).SequenceEqual("this"u8))) model.Extensions.Add(Name(n));
                    break;
            }
        }
        foreach (int owner in classes)
        {
            string name = Name(owner);
            var baseType = TypeName(Text(Bases(owner).FirstOrDefault(-1)));
            bool context = baseType is "DbContext" or CoreNamespace + ".DbContext" or ClassicNamespace + ".DbContext";
            bool shortBase = baseType == "DbContext";
            bool canUseGlobal = shortBase && !Visible(owner, ClassicNamespace, model) && !Visible(owner, "DbContext", model, true);
            bool core = baseType == CoreNamespace + ".DbContext" || canUseGlobal && Visible(owner, CoreNamespace, model);
            var identity = core || canUseGlobal ? new ContextType(QualifiedClass(owner), shortBase, !core) : null;
            model.Identity(name, identity);
            var sets = context ? model.Contexts[name] = new(StringComparer.Ordinal) : null;
            SortedSet<string>? sensitive = null;
            for (int n = owner + 1; n < tree[owner].Next; n++)
            {
                if (Kind(n) == "class_declaration") { n = tree[n].Next - 1; continue; }
                if (Kind(n) is not ("property_declaration" or "variable_declarator")) continue;
                string property = Name(n);
                if (property == "Database") model.Overrides.Add(name);
                if (Kind(n) != "property_declaration") continue;
                if (sets == null)
                {
                    if (SensitiveField(property)) (sensitive ??= new(StringComparer.Ordinal)).Add(property);
                    continue;
                }
                string type = Compact(Text(tree.Field(n, "type")));
                if (EntityType(type) is not {} entity) continue;
                sets[property] = entity;
                if (identity != null && !Visible(n, "DbSet", model, true) && CoreSet(type)) model.CoreSets.Add((name, property));
            }
            if (sensitive != null) model.Sensitive[name] = sensitive;
        }
        return model;
    }

    private string QualifiedClass(int node)
    {
        var names = tree.Ancestors(node).Where(i => Kind(i) is "class_declaration" or "namespace_declaration" or "file_scoped_namespace_declaration")
            .Select(n => Compact(Name(n))).Reverse().ToList();
        if (names.Count == 0 && Children(0, "file_scoped_namespace_declaration").FirstOrDefault(-1) is int ns && ns >= 0) names.Add(Compact(Name(ns)));
        names.Add(Name(node));
        return string.Join('.', names);
    }
    private static string? EntityType(string type)
    {
        int start = type.LastIndexOf("DbSet<", StringComparison.Ordinal);
        if (start < 0) return null;
        start += 6;
        int end = type.IndexOf('>', start);
        return end >= 0 ? Terminal(type[start..end].Trim().TrimEnd('?')) : null;
    }
    private static bool CoreSet(string type) => type.StartsWith("DbSet<", StringComparison.Ordinal) ||
        TypeName(type).StartsWith(CoreNamespace + ".DbSet<", StringComparison.Ordinal);

    private string? ModelVariable(int site, string name)
    {
        int method = FindAncestor(site, "method_declaration"), owner = FindAncestor(site, "class_declaration");
        string? selected = null;
        foreach (int n in ReceiverDeclarations(name))
        {
            if (n >= site) break;
            bool local = method >= 0 && method <= n && n < tree[method].Next;
            if (Kind(n) == "parameter")
            {
                if (local) selected = Text(tree.Field(n, "type"));
                continue;
            }
            if (!local && !(owner >= 0 && owner <= n && n < tree[owner].Next)) continue;
            selected = Text(tree.Field(tree[n].Parent, "type")).Trim();
            if (selected == "var")
            {
                string text = Compact(Text(n));
                int assign = text.IndexOf("=new", StringComparison.Ordinal);
                if (assign >= 0) selected = text[(assign + 4)..].Split(['(', '{'], 2)[0];
            }
        }
        return selected;
    }

    public void CollectEfSql(EfModel model)
    {
        foreach (int call in modelCalls)
        {
            int fn = tree.Field(call, "function");
            if (Kind(fn) != "member_access_expression") continue;
            string method = Compact(Name(fn)).Split('<', 2)[0];
            if (method is not ("FromSql" or "SqlQuery" or "SqlQueryRaw" or "ExecuteSqlCommand" or "ExecuteSqlCommandAsync")) continue;
            string receiver = Compact(Text(tree.Field(fn, "expression")));
            int[] args = Named(tree.Field(call, "arguments")).Select(n => Kind(n) == "argument" ? Named(n).LastOrDefault(-1) : n).Where(n => n >= 0).ToArray();
            if (args.Length == 0) continue;
            int query = args[0];
            if (method == "FromSql")
            {
                if (args.Length != 1 || Name(fn) != "FromSql") continue;
                if (ModelEntity(call, receiver, model) is not {} entity) continue;
                string[] parts = receiver.Split('.');
                string? bound = ModelVariable(call, parts[0]);
                if (bound == null) continue;
                string shortType = Terminal(bound.Trim().TrimEnd('?'));
                bool coreSet = parts.Length > 1 && model.CoreSets.Contains((shortType, receiver[(parts[0].Length + 1)..])) &&
                    Owns(bound, call, method) || CoreSet(Compact(ModelVariable(call, receiver) ?? "")) && HasCoreImport(call) && !model.Extensions.Contains(method);
                if (coreSet && !model.Types.Contains("DbSet") && !Visible(call, "DbSet", model, true) && BoundQuery(call, query, model)) continue;
                if (Identifier(Text(query).Trim()) && FindAncestor(call, "method_declaration") is int owner && owner >= 0)
                    query = ReceiverDeclarations(Text(query).Trim()).Where(n => Kind(n) == "variable_declarator" && owner <= n && n < call)
                        .Select(Initializer).LastOrDefault(query);
                AddSqlQuery(call, query, EfFrom, ["ef-core", "database", "sql", "legacy-from-sql", "single-string-overload", "model:" + entity], true);
            }
            else
            {
                if (!receiver.EndsWith(".Database", StringComparison.Ordinal) || ModelVariable(call, receiver[..^9]) is not {} bound ||
                    !model.Contexts.ContainsKey(Terminal(bound.Trim().TrimEnd('?')))) continue;
                if (method == "SqlQuery" && args.Length == 1 && Owns(bound, call, method) && BoundQuery(call, query, model)) continue;
                bool sqlQuery = method.StartsWith("SqlQuery", StringComparison.Ordinal);
                AddSqlQuery(call, query, sqlQuery ? EfQuery : EfExecute,
                    [method == "SqlQueryRaw" ? "ef-core" : "entity-framework", "database", "sql", sqlQuery ? "database-sql-query" : "legacy-execute-sql-command"], true);
            }
        }
        bool HasCoreImport(int site) => Visible(site, CoreNamespace, model) && !Visible(site, ClassicNamespace, model);
        bool Owns(string observed, int site, string method)
        {
            string type = TypeName(observed), name = Terminal(type);
            return model.Identities.GetValueOrDefault(name) is {} context && (type == name || type == context.Qualified) &&
                (!context.RequiresGlobal || model.Globals.Contains(CoreNamespace)) && !(context.ShortBase &&
                (model.Types.Contains("DbContext") || Visible(site, "DbContext", model, true))) && !Visible(site, name, model, true) &&
                !model.Overrides.Contains(name) && !model.Extensions.Contains(method) && HasCoreImport(site);
        }
    }

    private bool BoundQuery(int site, int query, EfModel model)
    {
        if (Kind(query) == "interpolated_string_expression") return true;
        string name = Text(query).Trim();
        int method = FindAncestor(site, "method_declaration");
        if (!Identifier(name) || method < 0 || tree.Ancestors(site).TakeWhile(n => n != method).Any(n => Kind(n) is
            "lambda_expression" or "anonymous_method_expression" or "local_function_statement")) return false;
        var decls = ReceiverDeclarations(name).Where(n => method < n && n < tree[method].Next && Kind(n) == "variable_declarator").Take(2).ToArray();
        if (decls.Length != 1 || decls[0] >= site) return false;
        int decl = decls[0], block = FindAncestor(decl, "block");
        if (block < 0 || site < block || site >= tree[block].Next || Kind(Initializer(decl)) != "interpolated_string_expression") return false;
        string type = Compact(Text(tree.Field(tree[decl].Parent, "type")));
        if (type.StartsWith("global::", StringComparison.Ordinal)) type = type[8..];
        if (type != "System.FormattableString" && !(type == "FormattableString" && Visible(decl, "System", model) &&
            !model.Types.Contains(type) && !Visible(decl, type, model, true))) return false;
        for (int n = method + 1; n < tree[method].Next; n++)
        {
            if (Kind(n) == "assignment_expression" && Text(tree.Field(n, "left")).Trim() == name) return false;
            if (Kind(n) is "argument" or "ref_expression")
            {
                string tail = Compact(Text(n)).Split(':')[^1];
                if (tail == "ref" + name || tail == "out" + name) return false;
            }
        }
        return true;
    }
}
