namespace Mehscan;

internal sealed record NativeSourceIndex(string Path, AstGrep.Language Language, string[] Headers, Dictionary<string, NativeCopyEffect?> Effects,
    HashSet<string>? AmbiguousFunctions,
    NativeConstructor[] Constructors, Dictionary<string, NativeRejectEffect?> Guards, HashSet<(string Name, int Arity)> GuardDeclarations,
    NativeInvalidationContract[] Invalidations);

internal sealed partial class NativeSourceProject(IEnumerable<NativeSourceIndex> indexes)
{
    private readonly Dictionary<string, NativeSourceIndex> documents = indexes.ToDictionary(index => index.Path,
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
    private Dictionary<string, Dictionary<string, string[]>>? prototypes;

    internal Dictionary<string, NativeCopyEffect?> Visible(string path)
    {
        var visible = new Dictionary<string, NativeCopyEffect?>(StringComparer.Ordinal);
        foreach (var document in Included(path))
            foreach (var (name, effect) in document.Effects)
                if (!visible.TryAdd(name, effect)) visible[name] = null;
        return visible;
    }

    internal IEnumerable<string> IncludedPaths(string path) => Included(path).Select(file => file.Path);

    internal bool HasUniqueExternalStateDefinition(string name, string caller, string definition) =>
        documents.TryGetValue(caller, out var source) && documents.Values.All(file =>
            file.Language != source.Language || documents.Comparer.Equals(file.Path, definition) || !file.Effects.ContainsKey(name));

    internal bool AmbiguousDefinition(string path, string name) =>
        documents.TryGetValue(path, out var file) && file.AmbiguousFunctions?.Contains(name) == true;

    internal void IndexInvalidationPrototypes(NativeDocument?[] sources, ParallelOptions workers)
    {
        if (!HasInvalidations) return;
        string[] names = InvalidationNames.ToArray();
        var results = new Dictionary<string, string[]>?[sources.Length];
        Parallel.For(0, sources.Length, workers, i =>
        {
            if (sources[i] is {} doc) results[i] = doc.IndexFunctionPrototypes(names);
        });
        prototypes = new(documents.Comparer);
        for (int i = 0; i < sources.Length; i++)
            if (sources[i] is {} doc && results[i] is { Count: > 0 } entries)
                prototypes.Add(doc.FullPath, entries);
    }

    internal IEnumerable<string> VisiblePrototypes(string path, string name)
    {
        if (prototypes == null) yield break;
        foreach (var file in Included(path))
            if (prototypes.TryGetValue(file.Path, out var entries) && entries.TryGetValue(name, out var signatures))
                foreach (var signature in signatures) yield return signature;
    }

    private IEnumerable<NativeSourceIndex> Included(string path)
    {
        var pending = new Queue<string>();
        var visited = new HashSet<string>(documents.Comparer);
        pending.Enqueue(path);
        while (pending.TryDequeue(out string? next))
        {
            if (!visited.Add(next) || !documents.TryGetValue(next, out var document)) continue;
            yield return document;
            foreach (string header in document.Headers) pending.Enqueue(header);
        }
    }
}

internal sealed partial class NativeDocument
{
    internal NativeSourceIndex IndexProjectContracts()
    {
        var includes = new List<string>();
        foreach (int include in Within(0, "preproc_include"))
        {
            int path = Field(include, "path");
            if (Kind(path) != "string_literal" || !WellFormed(include) || Available(include).State != "always") continue;
            if (Literals.Evaluate(path).Value is not StringLiteral { Value: var header } ||
                header.Length == 0 || header.Contains('\0') || Path.IsPathRooted(header)) continue;
            try { includes.Add(Path.GetFullPath(header, Path.GetDirectoryName(file.FullPath)!)); }
            catch (ArgumentException) { }
        }
        var effects = new Dictionary<string, NativeCopyEffect?>(StringComparer.Ordinal);
        HashSet<string>? ambiguous = null;
        var constructors = new List<NativeConstructor>();
        var guards = new Dictionary<string, NativeRejectEffect?>(StringComparer.Ordinal);
        var invalidations = new List<NativeInvalidationContract>();
        bool candidate = MightCopy();
        if (tree.Language == AstGrep.Language.Cpp && (HasText("class"u8) || HasText("struct"u8)))
            IndexConstructorDeclarations(constructors);
        bool documentsStatus = HasText("*/"u8);
        foreach (int function in Within(0, "function_definition"))
        {
            if (Available(function).State == "excluded") continue;
            if (tree.Language == AstGrep.Language.Cpp && candidate) IndexConstructorDefinition(function, constructors);
            if (!Names.FreeFunctionName(function, out string name)) continue;
            var effect = candidate ? SummarizeCopy(function) : null;
            if (!effects.TryAdd(name, effect))
            {
                effects[name] = null;
                (ambiguous ??= new(StringComparer.Ordinal)).Add(name);
            }
            if (tree.Language == AstGrep.Language.Cpp)
            {
                var guard = RejectionSummary(function, name);
                if (!guards.TryAdd(name, guard)) guards[name] = null;
            }
            if (documentsStatus && InvalidationContract(function, name) is {} invalidation) invalidations.Add(invalidation);
        }
        var declarations = new HashSet<(string, int)>();
        if (tree.Language == AstGrep.Language.Cpp && HasText("bool"u8))
            foreach (var (declaration, declarator, name) in FunctionDeclarations())
            {
                int[] parameters = Children(Field(declarator, "parameters")).ToArray();
                if (parameters.Length != 0 && Is(Field(parameters[0], "type"), "bool"u8))
                    declarations.Add((name, parameters.Length));
            }
        return new(file.FullPath, tree.Language, [..includes], effects, ambiguous, [..constructors], guards, declarations, [..invalidations]);
    }
}
