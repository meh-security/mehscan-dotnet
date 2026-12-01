using System.Text;

namespace Mehscan;

internal sealed partial class GoProject
{
    private readonly record struct PackageKey(string Directory, string Name);
    internal readonly record struct Function(GoDocument Document, int Node);
    private readonly ILookup<(PackageKey Package, string? Receiver, string Name), Function> functions;
    private readonly Dictionary<string, PackageKey> importPaths;
    private readonly HashSet<PackageKey> modulePackages;
    private readonly HashSet<(PackageKey Package, string Name)> declared;
    private readonly ILookup<(PackageKey Package, string Name), string> globals;
    private readonly Dictionary<(PackageKey Package, string Owner), GoTypeMembers?> types = [];
    private readonly HashSet<(PackageKey Package, string Owner, string Member)> changedFields = [];
    private readonly HashSet<string> unknownFieldWrites = new(StringComparer.Ordinal);
    private ILookup<string, (GoDocument Document, int Call)>? callsByName;
    private readonly Dictionary<string, ILookup<Function, (GoDocument Document, int Call)>> fieldCallers = new(StringComparer.Ordinal);
    internal bool UsesExec { get; }
    internal bool UsesGob { get; }
    internal bool UsesXorm { get; }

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
            UsesXorm |= doc.Imports("xorm.io/xorm");
            foreach (var (owner, members) in doc.PackageMembers())
            {
                var key = (Package(doc), owner);
                if (!types.TryAdd(key, members)) types[key] = null;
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
        var type = types.GetValueOrDefault((package, owner))?.Fields.GetValueOrDefault(member);
        return type != null && package != caller && types.ContainsKey((package, type)) ? module + "." + type : type;
    }

    internal void LinkCalls(GoDocument[] documents, Func<Location, bool> isReported, bool resolveInterfaceCalls)
    {
        if (resolveInterfaceCalls)
            foreach (var doc in documents) doc.LinkXormReceivers(this, documents);
        var summaries = documents.SelectMany(doc => doc.Summarize()).ToLookup(summary => (summary.Document, summary.Function));
        var names = summaries.Select(group => group.Key.Document.FunctionName(group.Key.Function)).ToHashSet(StringComparer.Ordinal);
        foreach (var doc in documents) doc.LinkCalls(this, summaries, names);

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
        FieldOwner(doc, owner) is {} key && types.GetValueOrDefault(key)?.Fields.GetValueOrDefault(member) != null &&
        (key.Package == Package(access) || member.Length > 0 && Rune.IsUpper(Rune.GetRuneAt(member, 0))) &&
        !unknownFieldWrites.Contains(member) && !changedFields.Contains((key.Package, key.Owner, member)) &&
        !changedFields.Contains((key.Package, key.Owner, ""));

    internal (GoDocument Document, int Call)? UniqueFieldCaller(GoDocument[] documents, Function target)
    {
        using var matches = Callers(documents, target).GetEnumerator();
        if (!matches.MoveNext()) return null;
        var call = matches.Current;
        return matches.MoveNext() ? null : call;
    }

    private IEnumerable<(GoDocument Document, int Call)> Callers(GoDocument[] documents, Function target)
    {
        string name = target.Document.FunctionName(target.Node);
        if (!fieldCallers.TryGetValue(name, out var callers))
        {
            callsByName ??= documents.SelectMany(d => d.NamedCalls()).ToLookup(c => c.Name, c => (c.Document, c.Call));
            callers = callsByName[name].Select(c => (Target: c.Document.InvocationTarget(this, c.Call), Site: c))
                .Where(c => c.Target.HasValue).ToLookup(c => c.Target.GetValueOrDefault(), c => c.Site);
            fieldCallers.Add(name, callers);
        }
        return callers[target];
    }
}

internal sealed partial class GoDocument
{
    internal IEnumerable<string> PackageNames() =>
        Functions.Keys.Concat(packageTypes.Select(n => Name(n, "name"))).Concat(bindings.Where(p => p.Value.Any(b => b.Scope == 0)).Select(p => p.Key));

    internal IEnumerable<(string Name, GoTypeMembers Members)> PackageMembers()
    {
        foreach (int declaration in packageTypes)
        {
            string name = Name(declaration, "name");
            if (name.Length > 0) yield return (name, ReadTypeMembers(declaration));
        }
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

    internal sealed record CallSummary(GoDocument Document, int Function, int Argument, string Rule, bool FromOrm = false);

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
            if (observation.Item.RuleId == "go-mongodb-query" && observation.Operands.TryGetValue("filter", out int mongoFilter) &&
                Kind(Unwrap(mongoFilter)) == "identifier")
                foreach (int index in ParameterInputs(mongoFilter, parameters, 0).Distinct())
                    yield return new(this, function, index, "go-request-object-mongodb-filter");
            if (observation.Item.RuleId is "go-database-query" or "go-extended-sqlx-query" or "go-extended-pgx-query" or "go-xorm-query" or "go-gorm-query" &&
                !observation.Item.Tags.Contains("query-role:structured-filter"))
            {
                if (!observation.Operands.TryGetValue("query", out int query)) continue;
                bool orm = observation.Item.RuleId is "go-xorm-query" or "go-gorm-query";
                foreach (int index in ParameterInputs(query, parameters, 0).Distinct())
                    yield return new(this, function, index, "go-sql-parameter-query-summary", orm);
                if (FixedQuery(query, 0))
                {
                    foreach (var (role, arg) in observation.Operands)
                        if (role is "arguments" or "parameters" || role.StartsWith("bound_argument_", StringComparison.Ordinal))
                            foreach (int index in ParameterInputs(arg, parameters, 0).Distinct())
                                yield return new(this, function, index, "go-sql-parameterization-summary-control", orm);
                    if (String(OriginValue(query)) is {} sql && IdParameter(sql) is int slot && slot >= 0 &&
                        (observation.Operands.TryGetValue(slot == 0 ? "arguments" : "bound_argument_" + slot, out int operand) ||
                            slot == 0 && observation.Operands.TryGetValue("parameters", out operand)))
                        foreach (int index in ParameterInputs(operand, parameters, 0).Distinct())
                            yield return new(this, function, index, "go-sql-resource-filter-summary", orm);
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

    internal void LinkCalls(GoProject project, ILookup<(GoDocument Document, int Function), CallSummary> summaries, HashSet<string> names)
    {
        if (summaries.Count == 0) return;
        foreach (var node in calls)
        {
            var call = Site(node);
            if (!names.Contains(call.Method) || call.Receiver < 0 && Lookup(call.Function) != null) continue;
            string? receiver = call.Module == null ? Type(call.Receiver) : null;
            var direct = call.Module != null || call.Receiver < 0 || receiver != null ? project.Resolve(this, call.Module, receiver, call.Method) : null;
            if ((direct ?? InvocationTarget(project, call)) is not {} target) continue;
            foreach (var summary in summaries[(target.Document, target.Node)])
            {
                if (direct == null && !summary.FromOrm) continue;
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
                    case "go-request-object-mongodb-filter":
                        CollectMongoRequestFilter(node, argument);
                        break;
                }
            }
        }
    }
}
