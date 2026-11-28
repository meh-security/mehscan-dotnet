using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using AstGrep;

namespace Mehscan;

internal static partial class ReviewBundles
{
    public static JsonObject SourcePlan(string root, string directory, string[] ids, bool supporting)
    {
        var cache = ReadInventoryCache(directory, root, out var fingerprint);
        return BuildSourcePlan(root, cache, fingerprint, ids, supporting);
    }

    public static JsonObject SourcePlanFromClose(string path, bool supporting)
    {
        var (run, digest, generation) = Reporting.ClosedReport.ReadCloseBinding(path);
        var project = Reporting.ProjectReceipt.Open(run);
        Require((ulong?)project.Admitted?["generation"] == generation && Str(project.Admitted?["findings_sha256"]) == digest,
            "Admitted project run differs from the close receipt");
        Reporting.ProjectReceipt.Outside(project.SourceRoot, Path.Combine(Path.GetDirectoryName(run)!, "findings.json"));
        var cache = ReadInventoryCache(project.Inventory, project.SourceRoot, out var fingerprint);
        Require(cache["scan"]!["impact_scope"] == null, "Comprehensive continuation requires a full-repository plan");
        var summary = Read(Path.Combine(project.Inventory, "inventory.json"));
        Require(Text(summary, "input_fingerprint") == fingerprint, "Inventory summary does not match cache");
        var catalog = cache["identity_catalog"];
        string key = Str(catalog?["repository"]?["repository_key"]) ?? throw new InvalidDataException("Project inventory requires repository identity");
        const string prefix = "mehscan-local-folder:v1:";
        if (key.StartsWith(prefix, StringComparison.Ordinal) && key.Length == prefix.Length + 64 && key[prefix.Length..].All(char.IsAsciiHexDigit))
            Require(key == prefix + Digest(BoundRoot(project.SourceRoot)), "Local inventory belongs to a different source folder");
        var excluded = Objects(cache["entries"]).Where(e => e["comprehensive_exclusion"] != null).Select(e => Str(e["review_id"])!).ToHashSet(StringComparer.Ordinal);
        string[] ids = [.. catalog!["subjects"]!.AsObject().Select(p => p.Key).Where(id => !excluded.Contains(id)).Order(ChangedSnapshot.PathOrder)];
        return BuildSourcePlan(project.SourceRoot, cache, fingerprint, ids, supporting);
    }

    private static JsonObject BuildSourcePlan(string root, JsonObject cache, string fingerprint, string[] ids, bool supporting)
    {
        const int budget = 48 * 1024;
        var order = ChangedSnapshot.PathOrder;
        var entries = Objects(cache["entries"]).ToArray();
        var requested = ids.ToHashSet(StringComparer.Ordinal);
        Require(requested.IsSubsetOf(entries.Select(e => Str(e["review_id"])!)), "Unknown source assignment claim");
        var claims = entries.Where(e => requested.Contains(Str(e["review_id"])!)).ToArray();
        var scope = cache["scan"]!["impact_scope"];
        var included = scope == null ? null : Objects(scope["changed_files"]).Concat(Objects(scope["included_files"]))
            .Select(f => Str(f["path"])!).ToHashSet(StringComparer.Ordinal);
        var failed = Objects(cache["scan"]!["coverage"]!["files"]).Where(f => Str(f["status"]) == "parse_failed").Select(f => Str(f["path"])!).ToHashSet(StringComparer.Ordinal);
        var assignments = new JsonArray();
        var excluded = new JsonArray();
        List<string> limitations = [];
        HashSet<string> accounted = new(StringComparer.Ordinal);
        List<JsonObject> pending = [];
        string directory = "";
        int bytes = 0;
        void Flush()
        {
            if (pending.Count == 0) return;
            var reviews = claims.Where(e => pending.Any(w => Str(w["path"]) == Str(e["path"]) && (ulong)(int)w["start_line"]! <= (ulong)e["line"]! &&
                (ulong)e["line"]! <= (ulong)(int)w["end_line"]!)).Select(e => Str(e["review_id"])!).ToArray();
            var windows = MapObjects(pending);
            assignments.Add((JsonNode)new JsonObject { ["id"] = Digest(WireJson(windows)), ["windows"] = windows, ["review_ids"] = JsonStrings(reviews) });
            accounted.UnionWith(reviews);
            pending.Clear();
            bytes = 0;
        }
        foreach (var file in new Repository(root).Discover().Where(Repository.IsReviewText).OrderBy(f => f.Relative, order))
        {
            string path = file.Relative, lower = path.ToLowerInvariant();
            if (included != null && !included.Contains(path)) continue;
            var parts = lower.Split('/');
            bool migration = parts.Contains("migrations");
            bool generated = lower.EndsWith(".designer.cs", StringComparison.Ordinal) || lower.EndsWith("modelsnapshot.cs", StringComparison.Ordinal);
            bool sql = lower.EndsWith(".sql", StringComparison.Ordinal);
            if (migration || sql || generated)
            {
                string productionPath = string.Join('/', path.Split('/').Where(p => !p.Equals("migrations", StringComparison.OrdinalIgnoreCase)));
                if (productionPath.EndsWith(".designer.cs", StringComparison.OrdinalIgnoreCase)) productionPath = productionPath[..^12] + ".cs";
                if (Nonproduction(productionPath)) continue;
            }
            bool eligible = !Nonproduction(path) && (file.Language != null || Path.GetExtension(lower) is ".razor" or ".cshtml" or ".aspx" or ".ascx" or
                ".html" or ".htm" or ".vue" or ".ejs" or ".jsp" or ".erb" or ".svelte" or ".twig" or ".liquid" or ".jinja" or ".jinja2" or ".j2" or ".mustache" or ".haml" or ".slim");
            if (!eligible && !generated && !migration && !sql && Path.GetExtension(lower) is not (".js" or ".jsx" or ".mjs" or ".cjs")) continue;
            byte[] raw;
            try { raw = SourceText.ReadBytes(file); }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException) { continue; }
            var text = Encoding.UTF8.GetString(raw);
            var lines = SourceLines(text);
            var csharp = lower.EndsWith(".cs", StringComparison.Ordinal) ? new CsharpReviewSource(file, raw) : null;
            string? reason = JavascriptAssetReason(path, text, raw, lines);
            if (reason != null) reason += "; available by targeted lookup";
            else if (sql) reason = "SQL source available by targeted lookup";
            else if (csharp?.SchemaMigration(migration, generated, text) == true) reason = "schema-only migration available by targeted lookup";
            else if (eligible && csharp?.EntityMapping(text) == true) reason = "schema-only entity mapping available by targeted lookup";
            else if (eligible && !supporting)
            {
                if (parts.SkipLast(1).Any(p => p.StartsWith("seeder", StringComparison.Ordinal) || p is "seed" or "seeds" or "seeding" or "benchmark" or "benchmarks" or "perf" or "performance"))
                    reason = "seed or performance source";
                else if (!failed.Contains(path) && csharp?.DeclarationsOnly() == true) reason = "declaration-only C# interfaces and enums";
                else if (csharp?.PassiveShape(text) == true) reason = "passive C# data shape available by targeted lookup";
            }
            string digest = Convert.ToHexStringLower(SHA256.HashData(raw));
            if (reason != null)
            {
                var reviews = claims.Where(e => Str(e["path"]) == path).Select(e => Str(e["review_id"])!).ToArray();
                excluded.Add((JsonNode)new JsonObject { ["path"] = path, ["reason"] = reason, ["review_ids"] = JsonStrings(reviews), ["source_sha256"] = digest, ["line_count"] = lines.Length });
                accounted.UnionWith(reviews);
                continue;
            }
            if (!eligible && !(migration && csharp != null)) continue;
            if (failed.Contains(path)) limitations.Add($"{path}: native scanning reported incomplete parsing; source remains assigned. Use exact source reads and scoped text references if AST navigation fails.");
            string parent = path.LastIndexOf('/') is var slash && slash >= 0 ? path[..slash] : "";
            for (int first = 0; first < lines.Length;)
            {
                int last = first, size = Encoding.UTF8.GetByteCount(lines[first]);
                if (size > budget) { limitations.Add($"{path}:{++first}: line exceeds source assignment budget"); continue; }
                while (last + 1 < lines.Length && last - first < 399)
                {
                    int added = Encoding.UTF8.GetByteCount(lines[last + 1]) + 1;
                    if (size + added > budget) break;
                    size += added;
                    last++;
                }
                if (parent != directory || bytes + size > budget || pending.Count >= 8) { Flush(); directory = parent; }
                pending.Add(new JsonObject { ["path"] = path, ["start_line"] = first + 1, ["end_line"] = last + 1,
                    ["source_sha256"] = digest, ["text"] = string.Join('\n', lines, first, last - first + 1) });
                bytes += size;
                first = last + 1;
            }
        }
        Flush();
        foreach (string id in ids)
            if (!accounted.Contains(id)) limitations.Add($"native claim {id} has no eligible source assignment; retain native review");
        var plan = new JsonObject { ["schema_version"] = "1", ["source_fingerprint"] = Copy(cache["source_fingerprint"]), ["inventory_fingerprint"] = fingerprint,
            ["selected_review_ids"] = JsonStrings(requested.Order(order)), ["include_supporting_source"] = supporting, ["excluded_sources"] = excluded,
            ["assignments"] = assignments, ["limitations"] = JsonStrings(limitations), ["plan_id"] = "" };
        plan["plan_id"] = Digest(WireJson(plan));
        return plan;
    }

    private static bool Nonproduction(string path) => Repository.IsNonproduction(path) || IsReviewMaterial(path);

    private static bool IsReviewMaterial(string path)
    {
        var lower = path.ToLowerInvariant();
        var parts = lower.Split('/');
        return parts.Any(p => p is "codefixes" or "code-fixes" or "hacking-instructor") ||
            parts.Contains("playground") && lower.EndsWith("/soln.py", StringComparison.Ordinal);
    }

    private static string? JavascriptAssetReason(string path, string text, byte[] raw, string[] lines)
    {
        if (Path.GetExtension(path).ToLowerInvariant() is not (".js" or ".jsx" or ".mjs" or ".cjs")) return null;
        string name = Path.GetFileName(path).ToLowerInvariant();
        if (new[] { ".min.js", ".min.mjs", ".min.cjs", ".bundle.js", ".bundle.mjs", ".bundle.cjs" }.Any(name.Contains)) return "JavaScript distribution filename";
        if (raw.Length < 65536) return null;
        var lengths = lines.Select(Encoding.UTF8.GetByteCount).ToArray();
        if (!lengths.Any(l => l >= 32768)) return null;
        if (lines.TakeLast(8).Select(l => l.TrimStart()).Where(l => l.StartsWith("//#", StringComparison.Ordinal) || l.StartsWith("//@", StringComparison.Ordinal))
            .Select(l => l[3..].TrimStart()).Any(l => l.StartsWith("sourceMappingURL=", StringComparison.Ordinal) && !string.IsNullOrWhiteSpace(l[16..])))
            return "JavaScript distribution with a source-map directive";
        if (new[] { ".prod.js", ".prod.mjs", ".prod.cjs" }.Any(name.Contains)) return "production JavaScript distribution filename";
        if (lengths.Where(l => l >= 2048).Sum() < raw.Length / 2 || !path.ToLowerInvariant().Split('/').SkipLast(1).Any(p => p is "wwwroot" or "public" or "static" or "assets") ||
            !(text.Contains("document.createElement", StringComparison.Ordinal) || text.Contains("window.", StringComparison.Ordinal))) return null;
        string prefix = Encoding.UTF8.GetString(raw, 0, 8192);
        if (new[] { "webpackUniversalModuleDefinition", "define.amd", "module.exports" }.All(prefix.Contains) && text.Contains("__webpack_require__", StringComparison.Ordinal))
            return "compact served JavaScript bundle with a Webpack runtime";
        if (new[] { "Object.defineProperty", "Cannot add the same private member more than once", "access private method", "instanceof WeakSet", "(function(" }.All(prefix.Contains) &&
            text.Split("@license", StringSplitOptions.None).Skip(1).Select(l => l.Split(['\n', '\r', '*'], 2)[0].Trim()).Where(l => l.Length > 0).Distinct().Take(2).Count() == 2)
            return "compact served JavaScript bundle with an esbuild runtime";
        return null;
    }
}
