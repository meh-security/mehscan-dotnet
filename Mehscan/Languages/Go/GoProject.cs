using System.Text;

namespace Mehscan;

internal sealed class GoProject
{
    private readonly record struct PackageKey(string Directory, string Name);
    internal readonly record struct Function(GoDocument Document, int Node);
    private readonly ILookup<(PackageKey Package, string? Receiver, string Name), Function> functions;
    private readonly Dictionary<string, PackageKey> importPaths;
    private readonly HashSet<PackageKey> modulePackages;
    private readonly HashSet<(PackageKey Package, string Name)> declared;
    private readonly ILookup<(PackageKey Package, string Name), string> globals;
    private readonly Dictionary<(PackageKey Package, string Owner), IReadOnlyDictionary<string, string>?> types = [];
    private readonly HashSet<(PackageKey Package, string Owner, string Member)> changedFields = [];
    private readonly HashSet<string> unknownFieldWrites = new(StringComparer.Ordinal);
    private ILookup<string, (GoDocument Document, int Call)>? callsByName;
    private readonly Dictionary<string, ILookup<Function, (GoDocument Document, int Call)>> fieldCallers = new(StringComparer.Ordinal);
    internal bool UsesExec { get; }
    internal bool UsesGob { get; }

    internal GoProject(GoDocument[] documents)
    {
        functions = documents.SelectMany(doc => doc.Callables().Select(c =>
            (Key: (Package(doc), c.Receiver, c.Name), Function: new Function(doc, c.Node)))).ToLookup(x => x.Key, x => x.Function);
        var packages = documents.DistinctBy(Package).ToArray();
        var modules = new Dictionary<string, string?>(StringComparer.Ordinal);
        var modulePaths = packages.Select(d => (Path: ImportPath(d, modules), Package: Package(d)))
            .Where(e => e.Path != null).ToArray();
        importPaths = modulePaths.GroupBy(e => e.Path!, StringComparer.Ordinal).Where(g => g.Count() == 1)
            .ToDictionary(g => g.Key, g => g.Single().Package, StringComparer.Ordinal);
        modulePackages = modulePaths.Select(e => e.Package).ToHashSet();
        declared = documents.SelectMany(doc => doc.PackageNames().Select(name => (Package(doc), name))).ToHashSet();
        globals = documents.SelectMany(doc => doc.PackageTypes().Select(value => (Key: (Package(doc), value.Name), value.Type)))
            .ToLookup(x => x.Key, x => x.Type);
        foreach (var doc in documents)
        {
            UsesExec |= doc.Imports("os/exec");
            UsesGob |= doc.Imports("encoding/gob");
            foreach (var (owner, fields) in doc.PackageFields())
            {
                var key = (Package(doc), owner);
                if (!types.TryAdd(key, fields)) types[key] = null;
            }
        }
    }

    private static PackageKey Package(GoDocument doc) => new(doc.Directory, doc.Package);

    private static string? ImportPath(GoDocument doc, Dictionary<string, string?> modules)
    {
        string? directory = System.IO.Path.GetDirectoryName(doc.FullPath);
        if (directory == null) return null;
        string location = doc.Directory;
        string origin = directory;
        while (directory != null)
        {
            if (!modules.TryGetValue(directory, out var module))
            {
                string path = System.IO.Path.Combine(directory, "go.mod");
                try
                {
                    module = ChangedPaths.Kind(path) == PathKind.File && new FileInfo(path).Length <= 65536
                        ? File.ReadLines(path).Select(line => line.Split("//", 2)[0].Trim())
                            .FirstOrDefault(line => line.StartsWith("module ", StringComparison.Ordinal))?[7..].Trim().Trim('"')
                        : null;
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException) { module = null; }
                modules[directory] = module;
            }
            if (!string.IsNullOrEmpty(module))
                return directory == origin ? module : module + "/" + System.IO.Path.GetRelativePath(directory, origin).Replace('\\', '/');
            if (location.Length == 0) break;
            location = System.IO.Path.GetDirectoryName(location) ?? "";
            directory = System.IO.Path.GetDirectoryName(directory);
        }
        return null;
    }

    internal Function? Resolve(GoDocument caller, string? module, string? receiver, string name)
    {
        var package = Package(caller);
        if (module != null && !importPaths.TryGetValue(module, out package)) return null;
        var candidates = functions[(package, receiver, name)];
        using var iterator = candidates.GetEnumerator();
        if (!iterator.MoveNext()) return null;
        var target = iterator.Current;
        return iterator.MoveNext() ? null : target;
    }

    internal bool UnboundExcerptName(GoDocument doc, string name)
    {
        var package = Package(doc);
        return !modulePackages.Contains(package) && !declared.Contains((package, name));
    }

    internal string? GlobalType(GoDocument doc, string name) =>
        globals[(Package(doc), name)].Take(2).ToArray() is [var type] ? type : null;

    internal bool HasDeclaredType(GoDocument doc, string name) => types.ContainsKey((Package(doc), name));

    internal string? FieldType(GoDocument doc, string owner, string member)
    {
        var caller = Package(doc);
        var package = caller;
        string? module = null;
        int separator = owner.LastIndexOf('.');
        if (separator >= 0)
        {
            module = owner[..separator];
            if (!importPaths.TryGetValue(module, out package)) return null;
            if (package != caller && (member.Length == 0 || !Rune.IsUpper(Rune.GetRuneAt(member, 0)))) return null;
            owner = owner[(separator + 1)..];
        }
        var type = types.GetValueOrDefault((package, owner))?.GetValueOrDefault(member);
        return type != null && package != caller && types.ContainsKey((package, type)) ? module + "." + type : type;
    }

    internal void LinkCalls(GoDocument[] documents, Func<Location, bool> isReported)
    {
        var summaries = documents.SelectMany(doc => doc.Summarize()).ToLookup(summary => (summary.Document, summary.Function));
        foreach (var doc in documents) doc.LinkCalls(this, summaries);

        if (!documents.Any(doc => doc.HasFieldConsumers)) return;
        foreach (var doc in documents)
        foreach (var (owner, member) in doc.FieldWrites())
        {
            if (FieldOwner(doc, owner) is {} key) changedFields.Add((key.Package, key.Owner, member));
            else if (owner == null && member.Length > 0) unknownFieldWrites.Add(member);
        }

        foreach (var doc in documents) doc.LinkFieldConsumers(this, documents, isReported);
    }

    private (PackageKey Package, string Owner)? FieldOwner(GoDocument doc, string? owner)
    {
        if (owner == null) return null;
        int separator = owner.LastIndexOf('.');
        if (separator < 0) return (Package(doc), owner);
        return importPaths.TryGetValue(owner[..separator], out var package) ? (package, owner[(separator + 1)..]) : null;
    }

    internal bool StableField(GoDocument access, GoDocument doc, string owner, string member) =>
        FieldOwner(doc, owner) is {} key && types.GetValueOrDefault(key)?.ContainsKey(member) == true &&
        (key.Package == Package(access) || member.Length > 0 && Rune.IsUpper(Rune.GetRuneAt(member, 0))) &&
        !unknownFieldWrites.Contains(member) && !changedFields.Contains((key.Package, key.Owner, member)) &&
        !changedFields.Contains((key.Package, key.Owner, ""));

    internal (GoDocument Document, int Call)? UniqueFieldCaller(GoDocument[] documents, Function target)
    {
        string name = target.Document.FunctionName(target.Node);
        if (!fieldCallers.TryGetValue(name, out var callers))
        {
            callsByName ??= documents.SelectMany(d => d.NamedCalls()).ToLookup(c => c.Name, c => (c.Document, c.Call));
            callers = callsByName[name].Select(c => (Target: c.Document.InvocationTarget(this, c.Call), Site: c))
                .Where(c => c.Target.HasValue).ToLookup(c => c.Target.GetValueOrDefault(), c => c.Site);
            fieldCallers.Add(name, callers);
        }
        using var matches = callers[target].GetEnumerator();
        if (!matches.MoveNext()) return null;
        var call = matches.Current;
        return matches.MoveNext() ? null : call;
    }
}

internal sealed partial class GoDocument
{
    internal IEnumerable<string> PackageNames() =>
        Functions.Keys.Concat(packageTypes.Select(n => Name(n, "name"))).Concat(bindings.Where(p => p.Value.Any(b => b.Scope == 0)).Select(p => p.Key));

    internal IEnumerable<(string Name, IReadOnlyDictionary<string, string> Fields)> PackageFields()
    {
        foreach (int declaration in packageTypes)
        {
            string name = Name(declaration, "name");
            if (name.Length > 0) yield return (name, ReadStructFields(declaration));
        }
    }

    private IReadOnlyDictionary<string, string> ReadStructFields(int declaration)
    {
        int structure = Field(declaration, "type");
        if (Kind(structure) != "struct_type" || !Valid(structure)) return System.Collections.Frozen.FrozenDictionary<string, string>.Empty;
        int fields = Children(structure).FirstOrDefault(n => Kind(n) == "field_declaration_list", -1);
        return Children(fields).Where(n => Kind(n) == "field_declaration")
            .SelectMany(n => Children(n).Where(id => tree.FieldName(id) == "name")
                .Select(id => (Name: Text(id), Type: DeclaredType(Field(n, "type")))))
            .GroupBy(f => f.Name, StringComparer.Ordinal)
            .Where(g => g.Count() == 1 && g.Single().Type != null)
            .ToDictionary(g => g.Key, g => g.Single().Type!, StringComparer.Ordinal);
    }

    internal IEnumerable<(string Name, string Type)> PackageTypes()
    {
        foreach (var (name, declarations) in bindings)
        foreach (var binding in declarations)
            if (binding.Scope == 0 && DeclaredType(binding.Type) is {} type) yield return (name, type);
    }

    internal IEnumerable<(string Name, int Node, string? Receiver)> Callables()
    {
        foreach (var (name, nodes) in Functions)
        foreach (int node in nodes) yield return (name, node, null);
        foreach (int node in methods)
        {
            int declaration = Children(Field(node, "receiver")).FirstOrDefault(-1);
            string? receiver = DeclaredType(Field(declaration, "type"));
            if (receiver != null) yield return (Name(node, "name"), node, receiver);
        }
    }

    internal bool ProtoRequest(int type)
    {
        string? name = DeclaredType(type);
        if (name == null || !name.EndsWith("Request", StringComparison.Ordinal) || !name.Contains('.')) return false;
        int function = Function(type);
        return Kind(function) == "method_declaration" && imports.Values.Contains("google.golang.org/grpc") &&
            Children(Field(function, "parameters")).Any(p => DeclaredType(Field(p, "type")) == "context.Context");
    }

    internal sealed record CallSummary(GoDocument Document, int Function, int Argument, string Rule);

    internal IEnumerable<CallSummary> Summarize()
    {
        foreach (var summary in SummarizeIdentity()) yield return summary;
        foreach (var observation in observations.Values)
        {
            int function = Function(observation.Node);
            if (Kind(function) is not ("function_declaration" or "method_declaration")) continue;
            var parameters = Children(Field(function, "parameters")).SelectMany(p => Children(p).Where(n => tree.FieldName(n) == "name")).ToArray();
            if (parameters.Length == 0) continue;
            if (observation.Item.RuleId == "go-ldap-search-request-filter" && observation.Operands.TryGetValue("filter", out int filter))
            {
                foreach (int index in ParameterInputs(filter, parameters, 0).Distinct())
                    yield return new(this, function, index, "go-ldap-filter-query-summary");
            }
            if (observation.Item.RuleId is "go-database-query" or "go-extended-sqlx-query" or "go-extended-pgx-query")
            {
                if (!observation.Operands.TryGetValue("query", out int query)) continue;
                foreach (int index in ParameterInputs(query, parameters, 0).Distinct())
                    yield return new(this, function, index, "go-sql-parameter-query-summary");
                if (FixedQuery(query, 0))
                {
                    foreach (var (role, arg) in observation.Operands)
                        if (role == "arguments" || role.StartsWith("bound_argument_", StringComparison.Ordinal))
                            foreach (int index in ParameterInputs(arg, parameters, 0).Distinct())
                                yield return new(this, function, index, "go-sql-parameterization-summary-control");
                    if (String(OriginValue(query)) is {} sql && IdParameter(sql) is int slot && slot >= 0 &&
                        observation.Operands.TryGetValue(slot == 0 ? "arguments" : "bound_argument_" + slot, out int operand))
                        foreach (int index in ParameterInputs(operand, parameters, 0).Distinct())
                            yield return new(this, function, index, "go-sql-resource-filter-summary");
                }
            }
        }
    }

    private IEnumerable<int> ParameterInputs(int n, int[] parameters, int depth)
    {
        if (n < 0 || depth > FlowDepth) yield break;
        n = Unwrap(n);
        if (Kind(n) == "identifier" && Lookup(n) is {} binding)
        {
            int index = Array.IndexOf(parameters, binding.Name);
            if (index >= 0 && Stable(binding, n)) yield return index;
            else if (Initializer(n) is int value && value >= 0)
                foreach (int argument in ParameterInputs(value, parameters, depth + 1)) yield return argument;
            yield break;
        }
        foreach (var child in Kind(n) == "call_expression" ? TransferArguments(Site(n), "query") : TransferNodes(n))
        foreach (var argument in ParameterInputs(child, parameters, depth + 1)) yield return argument;
    }

    internal void LinkCalls(GoProject project, ILookup<(GoDocument Document, int Function), CallSummary> summaries)
    {
        if (summaries.Count == 0) return;
        foreach (var node in calls)
        {
            var call = Site(node);
            if (call.Receiver < 0 && Lookup(call.Function) != null) continue;
            string? receiver = call.Module == null ? Type(call.Receiver) : null;
            if (call.Receiver >= 0 && call.Module == null && receiver == null) continue;
            if (project.Resolve(this, call.Module, receiver, call.Method) is not {} target) continue;
            foreach (var summary in summaries[(target.Document, target.Node)])
            {
                int argument = call.Arg(summary.Argument);
                if (argument < 0 || !Valid(argument)) continue;
                switch (summary.Rule)
                {
                    case "go-ldap-filter-query-summary":
                        Synthetic(node, summary.Rule, "sink", "ldap_query", Cwes("CWE-90"),
                            ["ldap", "filter", "bounded-function-summary"], Operands(("filter", argument)), LdapEngine);
                        break;
                    case "go-sql-parameter-query-summary":
                        Synthetic(node, summary.Rule, "sink", "database_query", Cwes("CWE-89"),
                            ["database", "sql", "bounded-function-summary"], Operands(("query", argument), ("target", call.Function)));
                        break;
                    case "go-sql-parameterization-summary-control":
                        Synthetic(node, summary.Rule, "sanitizer", "sql_parameterization", Cwes("CWE-89"),
                            ["database", "sql", "bounded-function-summary"], Operands(("bound_input", argument), ("target", call.Function)));
                        break;
                    case "go-sql-resource-filter-summary":
                        Synthetic(node, summary.Rule, "sink", "resource_access", Cwes("CWE-639"),
                            ["database", "sql", "resource-filter", "review-origin:decision-critical"], Operands(("filter", argument), ("target", call.Function)));
                        break;
                    case "go-cookie-helper-source":
                        Synthetic(node, summary.Rule, "source", "http_request_data", Cwes("CWE-20"),
                            ["http", "request", "cookie", "bounded-function-summary"], Operands(("name", argument), ("value", node)));
                        break;
                    case "go-md5-password-hash":
                        CollectPasswordDigest(node, argument, call.Function);
                        break;
                }
            }
        }
    }
}
