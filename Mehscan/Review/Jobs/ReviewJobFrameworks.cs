using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private static bool Manifest(string path)
        {
            string name = Path.GetFileName(path).ToLowerInvariant();
            return name.EndsWith(".csproj", StringComparison.Ordinal) || name is "package.json" or "pyproject.toml" or "requirements.txt" or "pom.xml"
                or "build.gradle" or "build.gradle.kts" or "go.mod" or "cargo.toml" or "composer.json";
        }
        private static string DirectoryOf(string path) => path.LastIndexOf('/') is int i && i >= 0 ? path[..i] : "";
        private static bool InsideScope(string scope, string path) => scope.Length == 0 || path.StartsWith(scope + "/", StringComparison.Ordinal);

        private List<(string Scope, JsonObject Fact)> Frameworks()
        {
            var eligible = input.Files.Values.Where(Repository.IsReviewText).ToArray();
            var scopes = eligible.Select(f => f.Relative).Where(Manifest).Select(DirectoryOf).Distinct().OrderByDescending(s => s.Length).ToArray();
            var found = new Dictionary<(string Scope, string Framework), JsonObject>();
            foreach (var file in eligible.OrderBy(f => f.Relative, ChangedSnapshot.PathOrder))
            {
                bool manifest = Manifest(file.Relative);
                if (file.Language == null && !manifest || IsReviewMaterial(file.Relative) || Repository.IsNonproduction(file.Relative)) continue;
                string scope = scopes.FirstOrDefault(s => InsideScope(s, file.Relative)) ?? DirectoryOf(file.Relative);
                if (!manifest && file.Language == Language.Csharp && found.ContainsKey((scope, "aspnet-core"))) continue;
                SourceText source;
                try
                {
                    if (new FileInfo(file.FullPath).Length > 512 * 1024) continue;
                    if (!sources.TryGetValue(file.Relative, out source!)) source = new(file);
                }
                catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException) { continue; }
                int start = 0;
                while (start < source.Bytes.Length)
                {
                    int length = source.Bytes.AsSpan(start).IndexOf((byte)'\n');
                    int end = length < 0 ? source.Bytes.Length : start + length + 1;
                    string line = Encoding.UTF8.GetString(source.Bytes.AsSpan(start, end - start)), trimmed = line.Trim();
                    foreach (string framework in FrameworkMarkers(file.Language, trimmed, manifest))
                    {
                        if (found.ContainsKey((scope, framework))) continue;
                        var location = JsonSerializer.SerializeToNode(source.Locate(start, end), OutputContext.Default.Location)!;
                        found.Add((scope, framework), ContextFact("framework_context", framework, location, line,
                            "bounded exact framework import, entrypoint, or manifest declaration; runtime activation unproved 1"));
                    }
                    if (!manifest && file.Language == Language.Csharp && found.ContainsKey((scope, "aspnet-core"))) break;
                    start = end;
                }
            }
            return found.OrderBy(p => p.Key.Scope, ChangedSnapshot.PathOrder).ThenBy(p => p.Key.Framework, StringComparer.Ordinal)
                .Select(p => (p.Key.Scope, p.Value)).ToList();
        }

        private static JsonObject ContextFact(string role, string symbol, JsonNode location, string excerpt, string engine)
        {
            return NeighborhoodFact(role, symbol, location, excerpt, "textual", engine);
        }

        private bool AddFrameworks(List<JsonObject> facts, HashSet<string> paths)
        {
            int count = 0;
            foreach (var (_, fact) in frameworks.Value.Where(f => paths.Any(p => InsideScope(f.Scope, p))))
            {
                if (count++ == 8) return true;
                facts.Add((JsonObject)fact.DeepClone());
            }
            return false;
        }
    }
}
