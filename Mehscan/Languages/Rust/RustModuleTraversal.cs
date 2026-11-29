namespace Mehscan;

internal sealed partial class RustProject
{
    private const int ModuleDetailLimit = 64;
    private const int ModuleConditionLimit = 8192;
    private const string LimitedModule = "source-module detail limit reached; inspect configuration dependencies";

    private readonly Dictionary<RustDocument, List<ModuleCondition>> configurations = [];
    private sealed record ModuleDependency(RustDocument Document, int Start, int End, string Target, ModuleDependency? Previous);
    private readonly record struct ModuleCondition(Availability Availability, ModuleDependency? Evidence, int Details)
    {
        internal ModuleCondition Constrain(Availability local, ModuleDependency? evidence, int details)
        {
            if (Availability.State == "excluded") return this;
            if (local.State == "excluded") return new(local, evidence, 1);
            var combined = RustDocument.CombineAvailability(Availability, local);
            if (combined.State != "always" && (details > ModuleDetailLimit || combined.Condition?.Length > ModuleConditionLimit))
                combined = new("unknown", LimitedModule);
            return new(combined, evidence, details);
        }
    }

    private readonly record struct ModuleVisit(RustDocument Document, int Body, Module Module, string Directory,
        ModuleCondition Condition, bool Exported, bool Leave = false);

    private void IndexModules(RustDocument root, Dictionary<string, RustDocument> sources)
    {
        var stack = new Stack<ModuleVisit>();
        var ancestry = new HashSet<(RustDocument, int)>();
        stack.Push(new(root, 0, new(root.Path, ""), Directory(root.Path), new(new("always"), null, 0), true));
        while (stack.TryPop(out var visit))
        {
            var (document, body, module, directory, condition, exported, leave) = visit;
            if (leave)
            {
                ancestry.Remove((document, body));
                continue;
            }
            if (!ancestry.Add((document, body))) continue;
            stack.Push(visit with { Leave = true });

            if (body == 0)
            {
                var local = document.OwnAvailabilityAt(0);
                if (local.State != "always" && condition.Availability.State != "excluded")
                {
                    int attribute = document.ApplicabilityAttribute(0);
                    var evidence = new ModuleDependency(document, attribute, attribute, document.Path,
                        local.State == "excluded" ? null : condition.Evidence);
                    condition = condition.Constrain(local, evidence, condition.Details + 1);
                }
                if (!physical.TryGetValue(document, out var routes)) physical.Add(document, routes = []);
                if (!routes.Contains(module)) routes.Add(module);
                if (!configurations.TryGetValue(document, out var settings)) configurations.Add(document, settings = []);
                settings.Add(condition);
            }
            if (condition.Availability.State == "always")
            {
                if (!modules.TryGetValue(module, out var sites)) modules.Add(module, sites = []);
                if (!sites.Contains((document, body))) sites.Add((document, body));
                if (exported) exportedModules.Add(module);
            }

            foreach (var declaration in document.ChildModules(body))
            {
                var child = new Module(module.Target, JoinModule(module.Name, declaration.Name));
                bool visible = exported && document.IsExported(declaration.Node);
                if (declaration.Body >= 0)
                {
                    var local = document.OwnAvailabilityAt(declaration.Node);
                    var next = ConstrainModule(condition, document, declaration, document.Path, local);
                    foreach (string path in ModuleDirectories(directory, declaration))
                        stack.Push(new(document, declaration.Body, child, path, next, visible));
                    continue;
                }

                string pathBase = body == 0 ? Directory(document.Path) : directory;
                var targets = ModuleTargets(directory, pathBase, declaration, sources);
                bool ambiguous = targets.Count > 1;
                foreach (var (target, childDirectory) in targets)
                {
                    var local = document.OwnAvailabilityAt(declaration.Node);
                    if ((ambiguous || declaration.Unresolved) && local.State != "excluded")
                        local = new("unknown", RustDocument.UnresolvedModule);
                    var next = ConstrainModule(condition, document, declaration, target.Path, local);
                    stack.Push(new(target, 0, child, childDirectory, next, visible));
                }
            }
        }
    }

    private static ModuleCondition ConstrainModule(ModuleCondition condition, RustDocument document,
        RustDocument.ModuleDeclarationSite declaration, string target, Availability local)
    {
        if (condition.Availability.State == "excluded") return condition;
        if (local.State == "excluded")
        {
            int attribute = document.ApplicabilityAttribute(declaration.Node);
            return condition.Constrain(local, new(document, attribute, attribute, target, null), 1);
        }
        int details = condition.Details + (local.State == "always" ? 1 : 2);
        var evidence = details <= ModuleDetailLimit
            ? new ModuleDependency(document, declaration.Start, declaration.Node, target, condition.Evidence)
            : condition.Evidence;
        return condition.Constrain(local, evidence, Math.Min(details, ModuleDetailLimit + 1));
    }

    private static IEnumerable<string> ModuleDirectories(string directory, RustDocument.ModuleDeclarationSite declaration)
    {
        if (declaration.Paths is not { Length: > 0 } || declaration.Unresolved)
            yield return Join(directory, declaration.Name);
        foreach (var path in declaration.Paths ?? [])
            if (ResolveRelative(directory, path) is {} child) yield return child;
    }

    private static HashSet<(RustDocument Document, string Directory)> ModuleTargets(string directory, string pathBase,
        RustDocument.ModuleDeclarationSite declaration, Dictionary<string, RustDocument> sources)
    {
        var targets = new HashSet<(RustDocument, string)>();
        if (declaration.Paths is not { Length: > 0 } || declaration.Unresolved)
        {
            string stem = Join(directory, declaration.Name);
            if (sources.TryGetValue(stem + ".rs", out var file)) targets.Add((file, stem));
            if (sources.TryGetValue(stem + "/mod.rs", out file)) targets.Add((file, stem));
        }
        foreach (var path in declaration.Paths ?? [])
            if (ResolveRelative(pathBase, path) is {} target && sources.TryGetValue(target, out var file))
                targets.Add((file, Directory(target)));
        return targets;
    }

    internal SourceConfiguration? ReportConfiguration(RustDocument document)
    {
        if (!configurations.TryGetValue(document, out var routes) || routes.Any(route => route.Availability.State == "always")) return null;
        string state = routes.Any(route => route.Availability.State == "unknown") ? "unknown" :
            routes.Any(route => route.Availability.State == "conditional") ? "conditional" : "excluded";
        var chosen = routes.Where(route => route.Availability.State == state).ToArray();
        var conditions = chosen.Select(route => route.Availability.Condition).Distinct().Take(ModuleDetailLimit + 1).ToArray();
        var witnesses = new HashSet<(RustDocument Document, int Start, int End, string Target)>();
        foreach (var route in chosen)
            for (var step = route.Evidence; step != null && witnesses.Count < ModuleDetailLimit; step = step.Previous)
                witnesses.Add((step.Document, step.Start, step.End, step.Target));

        string? detail = conditions.Length == 1 ? conditions[0] : $"any({string.Join(", ", conditions)})";
        if (state != "excluded" && (conditions.Length > ModuleDetailLimit || detail?.Length > ModuleConditionLimit))
            (state, detail) = ("unknown", LimitedModule);
        var dependencies = witnesses.Select(w => w.Document.ModuleDependency(w.Start, w.End, w.Target))
            .OrderBy(w => w.Declaration.Location.Path, StringComparer.Ordinal)
            .ThenBy(w => w.Declaration.Location.Start.Line)
            .ThenBy(w => w.Declaration.Location.Start.Column)
            .ThenBy(w => w.TargetPath, StringComparer.Ordinal).ToArray();
        return new(new(state, detail), dependencies);
    }
}

internal sealed partial class RustDocument
{
    internal readonly record struct ModuleDeclarationSite(int Node, int Start, string Name, int Body, string[]? Paths, bool Unresolved);

    internal IEnumerable<ModuleDeclarationSite> ChildModules(int body)
    {
        int start = -1;
        bool unresolved = false, explicitPath = false;
        List<string>? paths = null;
        foreach (int node in Children(body))
        {
            if (Kind(node) == "attribute_item")
            {
                if (start < 0) start = node;
                int attribute = Children(node).FirstOrDefault(-1);
                string name = Text(Children(attribute).FirstOrDefault(-1));
                if (name == "path")
                {
                    unresolved |= explicitPath;
                    explicitPath = true;
                    if (String(Field(attribute, "value")) is {} path) (paths ??= []).Add(path);
                    else unresolved = true;
                }
                else if (name == "cfg_attr")
                {
                    foreach (string path in ConditionalModulePaths(Field(attribute, "arguments"))) (paths ??= []).Add(path);
                }
                unresolved |= !TransparentModuleAttribute(name);
                continue;
            }

            if (Kind(node) == "mod_item" && WellFormed(node) && Named(node, "name") is { Length: > 0 } module)
                yield return new(node, start < 0 ? node : start, ModuleIdentifier(module), Field(node, "body"),
                    paths?.Distinct(StringComparer.Ordinal).ToArray(), unresolved);

            (start, unresolved, explicitPath, paths) = (-1, false, false, null);
        }
    }

    private IEnumerable<string> ConditionalModulePaths(int arguments)
    {
        if (arguments < 0) yield break;
        for (int token = arguments + 1; token < tree[arguments].Next; token++)
        {
            if (Kind(token) != "identifier" || Text(token) != "path") continue;
            int equals = tree[token].Next;
            if (equals >= tree[arguments].Next || Kind(equals) != "=") continue;
            int value = tree[equals].Next;
            if (value < tree[arguments].Next && Parent(value) == Parent(token) && String(value) is {} path) yield return path;
        }
    }

    private string? sourceHash;
    private string SourceHash() => sourceHash ??= Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(source.Bytes));

    internal ConfigurationDependency ModuleDependency(int start, int end, string target) =>
        new(source.Match(tree[start].Start, tree[end].End), SourceHash(), target);

    private static string ModuleIdentifier(string name) => name.StartsWith("r#", StringComparison.Ordinal) ? name[2..] : name;

    internal string InlineModule(int site, string prefix) =>
        string.Join("::", new[] { prefix }.Where(p => p.Length > 0)
            .Concat(tree.Ancestors(site).Where(n => Kind(n) == "mod_item").Reverse().Select(n => ModuleIdentifier(Named(n, "name")))));
}
