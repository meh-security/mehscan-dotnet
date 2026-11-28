using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal sealed class ScanInvestigation
{
    private readonly Repository repo;
    private readonly JsonObject scan;
    private readonly JsonObject[] evidence;
    private readonly Dictionary<string, string?> languages;
    private readonly Dictionary<string, List<Symbol>> outlines = new(StringComparer.Ordinal);
    private readonly HashSet<string> linked;
    private readonly Dictionary<string, string> outlineFailures = new(StringComparer.Ordinal);

    public ScanInvestigation(Repository repo)
    {
        this.repo = repo;
        scan = ScanReport.Read(repo, false, Environment.ProcessorCount, null);
        evidence = [.. scan["evidence"]!.AsArray().OfType<JsonObject>()];
        languages = scan["coverage"]!["files"]!.AsArray().ToDictionary(e => (string)e!["path"]!, e => (string?)e!["language"], StringComparer.Ordinal);
        linked = (scan["security_paths"]?.AsArray() ?? []).Select(p => (string)p!["sink_evidence_id"]!).ToHashSet(StringComparer.Ordinal);
    }

    private static JsonObject Provenance(string resolution, string engine) => new() { ["resolution"] = resolution, ["engine"] = engine };
    private static JsonObject Response(string operation, string engine, bool truncated, JsonObject result) =>
        new() { ["schema_version"] = "2.1", ["root"] = ".", ["operation"] = operation, ["provenance"] = Provenance("ast", engine),
            ["truncated"] = truncated, ["results"] = result };

    private List<Symbol> Outline(string path)
    {
        if (!outlines.TryGetValue(path, out var symbols)) outlines.Add(path, symbols = Symbols.File(repo, path).Results.Symbols);
        return symbols;
    }

    private static Location LocationOf(JsonNode row) => row["location"]!.Deserialize(OutputContext.Default.Location)!;
    private Symbol? Enclosing(Location location, bool imports = false) =>
        Outline(location.Path).Where(s => (imports || !s.IsImport) && s.Location.Start.ByteOffset <= location.Start.ByteOffset &&
            s.Location.End.ByteOffset >= location.End.ByteOffset).MinBy(s => s.Location.End.ByteOffset - s.Location.Start.ByteOffset);

    public Query<Enclosing> EnclosingById(string id)
    {
        var item = evidence.FirstOrDefault(e => (string?)e["id"] == id) ?? throw new ArgumentException($"evidence id \"{id}\" was not found");
        return new(".", "get_enclosing_symbol", new("ast", "ast-grep-outline 0.45.1"), false, new(id, Enclosing(LocationOf(item), true)));
    }

    internal static JsonObject Filter(Dictionary<string, string> args, string? language)
    {
        JsonObject filter = [];
        if (language != null) filter["language"] = language;
        if (args.TryGetValue("--kind", out var kind))
        {
            if (kind is not ("entrypoint" or "source" or "sink" or "guard" or "sanitizer" or "validation" or "resource" or "sensitive_operation" or "security_configuration" or "literal" or "secret"))
                throw new ArgumentException($"Unsupported evidence kind {kind}");
            filter["kind"] = kind;
        }
        if (args.TryGetValue("--capability", out var capability))
        {
            if (!FindingContract.FamilyOrder.Value.ContainsKey(capability)) throw new ArgumentException($"Unsupported capability {capability}");
            filter["capability"] = capability;
        }
        if (args.TryGetValue("--path", out var path))
        {
            path = path.Replace('\\', '/');
            while (path.StartsWith("./", StringComparison.Ordinal)) path = path[2..];
            if (path.Length == 0 || path.StartsWith('/') || path.Length > 1 && path[1] == ':' || path.Split('/').Contains(".."))
                throw new ArgumentException("evidence filter path must be relative and stay inside the scan root");
            filter["path"] = path;
        }
        return filter;
    }

    private IEnumerable<JsonObject> Select(JsonObject filter) => evidence.Where(e =>
    {
        string path = (string)e["location"]!["path"]!;
        return (filter["kind"] == null || (string?)filter["kind"] == (string?)e["kind"]) &&
            (filter["capability"] == null || (string?)filter["capability"] == (string?)e["capability"]) &&
            (filter["path"] == null || (string?)filter["path"] == path) &&
            (filter["language"] == null || (string?)filter["language"] == languages.GetValueOrDefault(path));
    });

    public JsonObject Evidence(JsonObject filter, int limit)
    {
        TextQueries.CheckLimit(limit);
        var selected = Select(filter).Take(limit + 1).ToArray();
        return Response("find_evidence", "mehscan deterministic evidence index", selected.Length > limit,
            new() { ["filter"] = filter, ["evidence"] = new JsonArray(selected.Take(limit).Select(e => e.DeepClone()).ToArray()) });
    }

    private sealed record UnitGroup(Location Anchor, Symbol? Symbol, List<string> Ids);

    public JsonObject Units(JsonObject filter, int limit, int contextLines)
    {
        if (limit is < 1 or > 100 || contextLines is < 0 or > 100) throw new ArgumentException("Units require a limit of 1 to 100 and 0 to 100 context lines");
        var groups = new Dictionary<Location, UnitGroup>();
        foreach (var item in Select(filter))
        {
            var location = LocationOf(item);
            var symbol = languages.GetValueOrDefault(location.Path) == null ? null : Enclosing(location);
            var anchor = symbol?.Location ?? location;
            if (!groups.TryGetValue(anchor, out var group)) groups.Add(anchor, group = new(anchor, symbol, []));
            group.Ids.Add((string)item["id"]!);
        }
        var job = ScanCandidates.Project(scan, "schema_version", "root", "coverage", "diagnostics");
        job["operation"] = "build_investigation_units";
        job["filter"] = filter;
        job["limits"] = new JsonObject { ["max_units"] = limit, ["context_lines"] = contextLines, ["max_evidence_per_unit"] = 100,
            ["max_imports_per_unit"] = 50, ["max_source_lines"] = 400, ["max_source_bytes"] = 65536 };
        job["truncated"] = groups.Count > limit;
        var units = new JsonArray();
        var perFile = evidence.ToLookup(e => (string)e["location"]!["path"]!, StringComparer.Ordinal);
        string? path = null;
        SourceText? snapshot = null;
        foreach (var group in groups.Values.OrderBy(g => g.Anchor.Path, ChangedSnapshot.PathOrder).ThenBy(g => g.Anchor.Start.ByteOffset)
            .ThenBy(g => g.Anchor.End.ByteOffset).Take(limit))
        {
            var anchor = group.Anchor;
            if (path != anchor.Path)
            {
                path = anchor.Path;
                snapshot = new SourceText(repo.Discover(path).Single());
            }
            var source = snapshot!.Slice(Math.Max(1, anchor.Start.Line - contextLines), anchor.End.Line + contextLines, out bool clipped);
            var range = group.Symbol == null ? source.Location : anchor;
            var items = perFile[path].Where(e => (int)e["location"]!["start"]!["byte_offset"]! >= range.Start.ByteOffset &&
                (int)e["location"]!["end"]!["byte_offset"]! <= range.End.ByteOffset).ToArray();
            var imports = outlines.GetValueOrDefault(path)?.Where(s => s.IsImport).ToArray() ?? [];
            var symbol = group.Symbol;
            JsonObject anchorJson = new() { ["location"] = JsonSerializer.SerializeToNode(anchor, OutputContext.Default.Location) };
            if (symbol != null) anchorJson["symbol"] = JsonSerializer.SerializeToNode(symbol, OutputContext.Default.Symbol);
            var unit = new JsonObject
            {
                ["id"] = EvidenceId.Hash("unit-", string.Create(CultureInfo.InvariantCulture, $"{path}\0{anchor.Start.ByteOffset}\0{anchor.End.ByteOffset}")),
                ["anchor"] = anchorJson, ["selected_evidence_ids"] = ScanReport.Strings(group.Ids),
                ["evidence"] = new JsonArray(items.Take(100).Select(e => e.DeepClone()).ToArray()),
                ["source"] = JsonSerializer.SerializeToNode(source with { LineRange = null }, OutputContext.Default.SourceMatch),
                ["context_truncated"] = clipped || items.Length > 100 || imports.Length > 50,
                ["provenance"] = new JsonObject { ["grouping"] = symbol != null ? Provenance("ast", "ast-grep-outline 0.45.1 enclosing range") : Provenance("textual", "bounded source-window grouping"),
                    ["source"] = Provenance("textual", "bounded-source-reader"), ["imports"] = Provenance("ast", "ast-grep-outline 0.45.1"),
                    ["guidance"] = Provenance("external", "mehscan built-in rule catalog") }
            };
            if (languages.GetValueOrDefault(path) is {} language) unit["language"] = language;
            if (imports.Length > 0) unit["imports"] = new JsonArray(imports.Take(50).Select(s => JsonSerializer.SerializeToNode(s, OutputContext.Default.Symbol)).ToArray());
            var capabilities = items.Select(e => (string)e["capability"]!).Distinct().OrderBy(c => FindingContract.FamilyOrder.Value[c]);
            var cwes = items.SelectMany(e => e["cwe_candidates"]?.AsArray() ?? []).Select(c => (string)c!).Distinct().Order(StringComparer.Ordinal);
            var guidance = new SortedSet<string>(ChangedSnapshot.PathOrder);
            foreach (var e in items)
                if (RuleCatalog.Metadata.Value.TryGetValue((string)e["rule_id"]!, out var rule)) guidance.UnionWith(rule.Guidance);
            var sources = items.Where(e => (string?)e["kind"] == "source").Select(e => (string)e["capability"]!).ToHashSet(StringComparer.Ordinal);
            if (items.Any(e => (string?)e["kind"] == "sink" && !linked.Contains((string)e["id"]!) && Compatible(e, sources)))
                guidance.Add("A compatible source and sink coexist in this unit, but deterministic bounded value flow did not connect them. Review the exact parameter-to-argument flow and any framework abstraction; do not assume a vulnerability from proximity alone.");
            AddList("capabilities", capabilities);
            AddList("cwe_candidates", cwes);
            AddList("ai_guidance", guidance);
            units.Add((JsonNode)unit);
            void AddList(string key, IEnumerable<string> values)
            {
                var list = ScanReport.Strings(values);
                if (list.Count > 0) unit[key] = list;
            }
        }
        job["units"] = units;
        return job;
    }

    private static bool Compatible(JsonNode sink, HashSet<string> sources) =>
        RuleCatalog.RelationSources.Value.TryGetValue((string)sink["capability"]!, out var supported) && supported.Overlaps(sources);

    public JsonObject Funnel()
    {
        var relations = RuleCatalog.RelationSources.Value;
        var eligible = relations.Values.SelectMany(x => x).ToHashSet(StringComparer.Ordinal);
        var sources = evidence.Where(e => (string?)e["kind"] == "source" && eligible.Contains((string)e["capability"]!)).ToArray();
        var sinks = evidence.Where(e => (string?)e["kind"] == "sink" && relations.ContainsKey((string)e["capability"]!)).ToArray();
        Location? Anchor(JsonNode e)
        {
            var loc = LocationOf(e);
            if (languages.GetValueOrDefault(loc.Path) == null || outlineFailures.ContainsKey(loc.Path)) return null;
            try { return Enclosing(loc)?.Location; }
            catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                outlineFailures.Add(loc.Path, error.Message);
                return null;
            }
        }
        var anchors = new Dictionary<Location, HashSet<string>>();
        foreach (var source in sources)
        {
            if (Anchor(source) is not {} anchor) continue;
            if (!anchors.TryGetValue(anchor, out var caps)) anchors.Add(anchor, caps = new(StringComparer.Ordinal));
            caps.Add((string)source["capability"]!);
        }
        var families = new JsonObject();
        int compatible = 0, linkedSinks = 0, unlinked = 0;
        foreach (var group in sinks.GroupBy(s => (string)s["capability"]!))
        {
            int paired = 0, connected = 0, missing = 0;
            foreach (var sink in group)
            {
                bool pair = Anchor(sink) is {} anchor && anchors.TryGetValue(anchor, out var caps) && Compatible(sink, caps);
                if (pair) paired++;
                if (linked.Contains((string)sink["id"]!)) connected++;
                else if (pair) missing++;
            }
            compatible += paired; linkedSinks += connected; unlinked += missing;
            families[group.Key] = new JsonObject { ["sink_observations"] = group.Count(), ["sinks_with_compatible_source_in_symbol"] = paired,
                ["linked_sink_observations"] = connected, ["unlinked_sinks_with_compatible_source_in_symbol"] = missing };
        }
        var interpretation = new List<string>
        {
            "A sink without a compatible source in the same enclosing symbol remains isolated evidence; cross-function flow is not inferred.",
            "An unlinked same-symbol sink is an AI review lead, not a vulnerability: the bounded value-flow builder did not connect the observed source to that sink input.",
            "Security-path count can exceed linked sink count when multiple source observations reach one sink."
        };
        var result = new JsonObject { ["parse_failed_files"] = scan["coverage"]!["totals"]!["parse_failed"]!.DeepClone(),
            ["relation_source_observations"] = sources.Length, ["remote_source_observations"] = sources.Count(e => (string?)e["capability"] is "http_request_data" or "rpc_request_data"),
            ["eligible_sink_observations"] = sinks.Length, ["sinks_with_compatible_source_in_symbol"] = compatible, ["linked_sink_observations"] = linkedSinks,
            ["unlinked_sinks_with_compatible_source_in_symbol"] = unlinked, ["sinks_without_compatible_source_in_symbol"] = sinks.Length - compatible,
            ["security_paths"] = scan["security_paths"]?.AsArray().Count ?? 0, ["by_capability"] = families };
        if (outlineFailures.Count > 0)
        {
            var failures = new JsonObject();
            interpretation.Add($"Outline extraction failed for {outlineFailures.Count} files; same-symbol compatibility is unavailable for those files. Scan evidence and linked paths are retained.");
            foreach (var (file, message) in outlineFailures.OrderBy(p => p.Key, ChangedSnapshot.PathOrder)) { failures[file] = message; interpretation.Add(message); }
            result["outline_failures"] = failures;
        }
        result["interpretation"] = ScanReport.Strings(interpretation);
        return Response("relationship_funnel", "mehscan relation-funnel summary 1", false, result);
    }
}
