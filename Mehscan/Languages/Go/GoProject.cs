namespace Mehscan;

internal sealed class GoProject
{
    private readonly record struct PackageKey(string Directory, string Name);
    internal readonly record struct Function(GoDocument Document, int Node);
    private readonly ILookup<(PackageKey Package, string? Receiver, string Name), Function> functions;
    private readonly ILookup<string, PackageKey> importPaths;
    private readonly HashSet<PackageKey> modulePackages;
    private readonly HashSet<(PackageKey Package, string Name)> declared;
    private readonly ILookup<(PackageKey Package, string Name), string> globals;

    internal GoProject(GoDocument[] documents)
    {
        functions = documents.SelectMany(doc => doc.Callables().Select(c =>
            (Key: (Package(doc), c.Receiver, c.Name), Function: new Function(doc, c.Node)))).ToLookup(x => x.Key, x => x.Function);
        var packages = documents.DistinctBy(Package).ToArray();
        var modules = new Dictionary<string, string?>(StringComparer.Ordinal);
        var modulePaths = packages.Select(d => (Path: ImportPath(d, modules), Package: Package(d)))
            .Where(e => e.Path != null).ToArray();
        importPaths = modulePaths.ToLookup(e => e.Path!, e => e.Package, StringComparer.Ordinal);
        modulePackages = modulePaths.Select(e => e.Package).ToHashSet();
        declared = documents.SelectMany(doc => doc.PackageNames().Select(name => (Package(doc), name))).ToHashSet();
        globals = documents.SelectMany(doc => doc.PackageTypes().Select(value => (Key: (Package(doc), value.Name), value.Type)))
            .ToLookup(x => x.Key, x => x.Type);
    }

    private static PackageKey Package(GoDocument doc) => new(System.IO.Path.GetDirectoryName(doc.Path) ?? "", doc.Package);

    private static string? ImportPath(GoDocument doc, Dictionary<string, string?> modules)
    {
        string? directory = System.IO.Path.GetDirectoryName(doc.FullPath);
        if (directory == null) return null;
        string location = System.IO.Path.GetDirectoryName(doc.Path) ?? "";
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
        if (module != null)
        {
            var matches = importPaths[module].ToArray();
            if (matches is not [var scope]) return null;
            package = scope;
        }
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

    internal void LinkCalls(GoDocument[] documents)
    {
        var summaries = documents.SelectMany(doc => doc.Summarize()).ToLookup(summary => (summary.Document, summary.Function));
        foreach (var doc in documents) doc.LinkCalls(this, summaries);
    }
}

internal sealed partial class GoDocument
{
    internal IEnumerable<string> PackageNames() =>
        Functions.Keys.Concat(localTypes.Keys).Concat(bindings.Where(p => p.Value.Any(b => b.Scope == 0)).Select(p => p.Key));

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
