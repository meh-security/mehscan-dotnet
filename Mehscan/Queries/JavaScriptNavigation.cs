using AstGrep;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Mehscan;

internal sealed record ImportTarget(Symbol Import, string Status,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.Never)] string? SourcePath, string Scope);

internal sealed class JavaScriptNavigation
{
    private const int MaxDepth = 8, MaxNodes = 128, MaxEdges = 128, MaxFiles = 32;
    private const int MaxFileBytes = 262_144, MaxTotalBytes = 1_048_576;
    private const int MaxCandidateVisits = 256;
    private readonly Dictionary<string, SourceFile> files;
    private readonly JavaScriptImports resolver;

    internal JavaScriptNavigation(Repository repository)
    {
        var discovered = repository.Discover(includeTests: true);
        files = discovered.ToDictionary(f => f.Relative, StringComparer.Ordinal);
        resolver = new(discovered);
    }

    internal Query<List<ImportTarget>> ImportTargets(string path)
    {
        var file = File(path);
        if (file.Language is not {} language || !JavaScriptAnalysis.Supports(language))
            throw new InvalidDataException("import targets currently require JavaScript or TypeScript");
        var source = new SourceText(file);
        var tree = new SyntaxTree(language, source.Bytes);
        if (ParseErrors.HasUnsupported(tree)) throw new InvalidDataException($"could not build outline for {file.Relative}: parser produced ERROR or missing nodes");
        var results = Symbols.FromTree(tree, source).Where(s => s.IsImport && s.AstKind == "import_statement").Select(symbol =>
        {
            var (status, target) = ResolveModule(file.Relative, symbol.Name.Trim('\'', '"'), false);
            return new ImportTarget(symbol, status, target,
                "module_source_only; exported member, runtime provider and caller applicability remain unproven");
        }).ToList();
        return new(".", "get_import_targets", new("ast", "ast-grep-outline and node module resolver"), false, results);
    }

    internal Query<JsonObject> ExportTarget(string path, string name)
    {
        if (name.Length is 0 or > 200 || !Initial(name[0]) || name.Skip(1).Any(c => !Initial(c) && !char.IsAsciiDigit(c)))
            throw new ArgumentException("export name must be a simple JavaScript identifier or default");
        string entry = File(path).Relative;
        var search = new ExportSearch(this);
        var result = search.Follow(entry, name);
        return new(".", "get_export_target", new("ast", "bounded native export summaries and node module resolver"), search.Truncated, result);

        static bool Initial(char c) => c is '_' or '$' || char.IsAsciiLetter(c);
    }

    private SourceFile File(string path)
    {
        string relative = path.Replace('\\', '/');
        while (relative.StartsWith("./", StringComparison.Ordinal)) relative = relative[2..];
        if (relative.StartsWith('/') || relative.Contains(':') || relative.Split('/').Contains(".."))
            throw new ArgumentException("Query path must stay inside the scan root");
        return files.TryGetValue(relative, out var file) ? file : throw new IOException($"File '{relative}' was not found under the scan root");
    }

    private (string Status, string? Path) ResolveModule(string from, string specifier, bool commonJs)
    {
        if (specifier.StartsWith("node:", StringComparison.Ordinal)) return ("external", null);
        if (resolver.SourceTarget(from, specifier, commonJs, files) is {} path)
            return files[path].Language is {} language && JavaScriptAnalysis.Supports(language) ? ("source", path) : ("unresolved", null);
        bool local = specifier.StartsWith('.') || specifier.StartsWith('/') || specifier.StartsWith('#') || resolver.IsWorkspace(specifier);
        return (local ? "unresolved" : "external", null);
    }

    private sealed class ExportSearch(JavaScriptNavigation navigation)
    {
        private readonly record struct Member(string Path, string Name);
        private readonly Dictionary<string, JavaScriptModule> modules = new(StringComparer.Ordinal);
        private readonly Dictionary<Member, List<(Member Target, bool Local)>> links = [];
        private readonly JsonArray nodes = [], gaps = [];
        private int parsedBytes, edges;
        internal bool Truncated { get; private set; }

        internal JsonObject Follow(string path, string name)
        {
            var entry = new Member(path, name);
            ReadReachableExports(entry);
            var (candidates, incomplete) = ResolveCandidates(entry);
            return BuildResult(entry, candidates, incomplete);
        }

        private void ReadReachableExports(Member entry)
        {
            var queue = new Queue<(Member Item, int Depth)>();
            var seen = new HashSet<Member>();
            queue.Enqueue((entry, 0));
            while (queue.TryDequeue(out var work))
            {
                var (item, depth) = work;
                if (!seen.Add(item)) continue;
                if (depth >= MaxDepth || seen.Count > MaxNodes)
                {
                    Truncated = true;
                    gaps.Add((JsonNode)new JsonObject { ["path"] = item.Path, ["name"] = item.Name, ["reason"] = "depth_or_node_bound" });
                    continue;
                }
                if (!modules.TryGetValue(item.Path, out var module) && (module = Load(item.Path)) == null) continue;
                IEnumerable<JavaScriptImportEdge> targets = module.Exports.TryGetValue(item.Name, out var edge) ? [edge] :
                    item.Name == "default" ? [] : module.Stars.Select(specifier => new JavaScriptImportEdge(specifier, item.Name));
                var hops = new JsonArray();
                var linked = new List<(Member, bool)>();
                links.Add(item, linked);
                foreach (var target in targets)
                {
                    if (edges == MaxEdges) { Bound(item.Path, "edge_bound"); break; }
                    edges++;
                    if (target.Module.Length == 0)
                    {
                        string status = target.Name == null ? "reassigned_or_unsupported" : "local";
                        if (target.Name is {} local) linked.Add((new(item.Path, local), true));
                        else gaps.Add((JsonNode)new JsonObject { ["path"] = item.Path, ["name"] = item.Name, ["reason"] = status });
                        hops.Add((JsonNode)new JsonObject { ["name"] = target.Name ?? "", ["status"] = status });
                        continue;
                    }
                    var (resolution, source) = navigation.ResolveModule(item.Path, target.Module, target.CommonJs);
                    if (source != null)
                    {
                        var child = new Member(source, target.Name!);
                        linked.Add((child, false));
                        queue.Enqueue((child, depth + 1));
                    }
                    else gaps.Add((JsonNode)new JsonObject { ["path"] = item.Path, ["module"] = target.Module, ["reason"] = resolution });
                    hops.Add((JsonNode)new JsonObject { ["module"] = target.Module, ["name"] = target.Name, ["status"] = resolution, ["path"] = source });
                }
                nodes.Add((JsonNode)new JsonObject { ["path"] = item.Path, ["name"] = item.Name, ["hops"] = hops });
            }
        }

        private (HashSet<Member> Candidates, bool Incomplete) ResolveCandidates(Member entry)
        {
            var found = new HashSet<Member>();
            var active = new HashSet<Member>();
            bool incomplete = false;
            int visits = 0;
            Collect(entry, 0);
            return (found, incomplete);

            void Collect(Member item, int depth)
            {
                if (++visits > MaxCandidateVisits || depth >= MaxDepth || !active.Add(item)) { incomplete = true; return; }
                if (links.TryGetValue(item, out var children))
                {
                    foreach (var (target, local) in children)
                        if (local) found.Add(target);
                        else Collect(target, depth + 1);
                }
                else incomplete = true;
                active.Remove(item);
            }
        }

        private JsonObject BuildResult(Member entry, HashSet<Member> found, bool incomplete)
        {
            bool ambiguous = found.Count > 1;
            Member? candidate = found.Count == 1 && !Truncated && !incomplete && gaps.Count == 0 ? found.Single() : null;
            return new()
            {
                ["entry_path"] = entry.Path, ["export_name"] = entry.Name,
                ["status"] = candidate.HasValue ? "unique_source_candidate" : Truncated || incomplete || gaps.Count > 0 ? "incomplete" : "unresolved_or_ambiguous",
                ["candidate"] = candidate is {} targetCandidate ? new JsonObject { ["path"] = targetCandidate.Path, ["name"] = targetCandidate.Name, ["adapted"] = false } : null,
                ["nodes"] = nodes, ["gaps"] = gaps, ["resolver_incomplete"] = incomplete, ["ambiguous"] = ambiguous,
                ["parsed_files"] = new JsonArray(modules.Keys.Order(StringComparer.Ordinal).Select(p => (JsonNode?)JsonValue.Create(p)).ToArray()),
                ["parsed_bytes"] = parsedBytes,
                ["limits"] = new JsonObject { ["depth"] = MaxDepth, ["nodes"] = MaxNodes, ["edges"] = MaxEdges, ["files"] = MaxFiles,
                    ["file_bytes"] = MaxFileBytes, ["total_bytes"] = MaxTotalBytes },
                ["scope"] = "Static source navigation only; runtime provider, selected build conditions and caller applicability remain unproven."
            };
        }

        private JavaScriptModule? Load(string path)
        {
            if (modules.Count >= MaxFiles) { Bound(path, "file_bound"); return null; }
            var file = navigation.files[path];
            if (file.Language is not {} language || !JavaScriptAnalysis.Supports(language)) { Gap(path, "unsupported_language"); return null; }
            try
            {
                using var stream = System.IO.File.OpenRead(file.FullPath);
                if (stream.Length > MaxFileBytes || parsedBytes + stream.Length > MaxTotalBytes) { Bound(path, "source_byte_bound"); return null; }
                var bytes = new byte[(int)stream.Length];
                stream.ReadExactly(bytes);
                parsedBytes += bytes.Length;
                if (bytes.AsSpan().Contains((byte)0) || !System.Text.Unicode.Utf8.IsValid(bytes)) { Gap(path, "source_unavailable"); return null; }
                var tree = new SyntaxTree(language, bytes);
                var document = new JavaScriptDocument(path, tree, new SourceText(path, bytes));
                if (document.HasUnsupportedSyntax) { Gap(path, "parse_failed"); return null; }
                var module = document.ModuleInfo(navigation: true);
                modules.Add(path, module);
                return module;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Gap(path, "source_unavailable");
                return null;
            }
        }

        private void Gap(string path, string reason) => gaps.Add((JsonNode)new JsonObject { ["path"] = path, ["reason"] = reason });
        private void Bound(string path, string reason)
        {
            Truncated = true;
            Gap(path, reason);
        }
    }
}
