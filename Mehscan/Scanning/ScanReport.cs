using AstGrep;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static class ScanReport
{
    public static JsonObject Read(Repository repo, bool includeTests, int jobs, ChangeRequest? changes, ScanProfile? profile = null,
        bool includeReviewQuestions = false, CsharpSyntaxCache? csharpSyntax = null)
    {
        using var timer = profile?.Measure("scan");
        List<string> excluded = [];
        List<SourceFile> files;
        using (profile?.Measure("discovery")) files = repo.Discover(includeTests: includeTests, listLinks: true, ignoredSubtrees: excluded);
        var result = Scanner.Evidence(files.Where(f => !f.IsLink).ToList(), includeTests, jobs, changes, true, profile, includeReviewQuestions, csharpSyntax);
        using var finalization = profile?.Measure("finalization");
        JsonArray evidence, paths;
        using (profile?.Measure("report_materialization"))
        {
            evidence = JsonSerializer.SerializeToNode(result.Evidence, OutputContext.Default.EvidenceItemArray)!.AsArray();
            paths = JsonSerializer.SerializeToNode(result.SecurityPaths ?? [], OutputContext.Default.DirectPathArray)!.AsArray();
        }
        var diagnostics = new JsonArray();
        foreach (string message in result.Diagnostics) diagnostics.Add((JsonNode)new JsonObject { ["level"] = "warning", ["message"] = message });
        if (repo.NativeBuildDiagnostic is {} buildDiagnostic)
            diagnostics.Add((JsonNode)new JsonObject { ["level"] = "warning", ["message"] = buildDiagnostic, ["path"] = "compile_commands.json" });
        var coverage = Coverage(files, result, evidence, excluded, !Directory.Exists(repo.Root), diagnostics, profile);
        if (result.Configurations is { Count: > 0 } configurations)
            coverage["source_configurations"] = JsonSerializer.SerializeToNode(configurations, OutputContext.Default.DictionaryStringSourceConfiguration);
        if (result.ImpactScope is { ResultPolicy: "changed_locations" } scope)
            RetainChanged(scope, evidence, paths);
        JsonObject report = new() { ["schema_version"] = "2.1", ["root"] = ".", ["evidence"] = evidence, ["coverage"] = coverage };
        if (paths.Count > 0) report["security_paths"] = paths;
        if (diagnostics.Count > 0) report["diagnostics"] = diagnostics;
        if (result.ImpactScope != null) report["impact_scope"] = JsonSerializer.SerializeToNode(result.ImpactScope, OutputContext.Default.ImpactScope);
        return report;
    }

    internal static JsonObject? ProjectChangedEvidence(EvidenceReport report)
    {
        if (report.ImpactScope is not { ResultPolicy: "changed_locations" } scope) return null;
        var output = JsonSerializer.SerializeToNode(report, OutputContext.Default.EvidenceReport)!.AsObject();
        RetainChanged(scope, output["evidence"]!.AsArray(), output["security_paths"]?.AsArray() ?? []);
        return output;
    }

    public static void WriteSummary(JsonObject scan, TextWriter writer)
    {
        writer.WriteLine($"root: {scan["root"]}");
        if (scan["impact_scope"] is {} scope)
        {
            writer.WriteLine($"diff scope: {scope["strategy"]} (result policy: {scope["result_policy"]}, {scope["included_file_count"]} files analyzed)");
            foreach (var reason in scope["reasons"]?.AsArray() ?? []) writer.WriteLine($"  scope reason: {reason}");
        }
        var evidence = scan["evidence"]!.AsArray();
        var coverage = scan["coverage"]!;
        var totals = coverage["totals"]!;
        writer.WriteLine($"evidence: {evidence.Count}");
        writer.WriteLine($"security paths: {scan["security_paths"]?.AsArray().Count ?? 0}");
        writer.WriteLine($"files: {totals["scanned"]} code scanned, {(int?)totals["secret_scanned"] ?? 0} secret-only scanned, {(int?)totals["secret_skipped"] ?? 0} secret-only skipped, {totals["parse_failed"]} parse failed, {totals["unsupported"]} unsupported, {totals["ignored"]} ignored");
        foreach (var item in evidence)
        {
            var loc = item!["location"]!;
            string capability = string.Concat(((string)item["capability"]!).Split('_').Select(w => char.ToUpperInvariant(w[0]) + w[1..]));
            writer.WriteLine($"{loc["path"]}:{loc["start"]!["line"]}:{loc["start"]!["column"]}  {capability}  {item["rule_id"]}");
        }
        if (coverage["ignored_subtrees"] is JsonArray { Count: > 0 } excluded)
            writer.WriteLine("ignored subtrees: " + string.Join(", ", excluded.Select(p => (string)p!)));
    }

    private static void RetainChanged(ImpactScope scope, JsonArray evidence, JsonArray paths)
    {
        var changes = scope.ChangedFiles.ToDictionary(f => f.Path, StringComparer.Ordinal);
        bool Changed(JsonNode location) => changes.TryGetValue((string)location["path"]!, out var file) &&
            (file.ChangedLines is not { Length: > 0 } lines || lines.Any(r =>
                (int)location["start"]!["line"]! <= r.End && (int)location["end"]!["line"]! >= r.Start));
        HashSet<string> required = new(StringComparer.Ordinal);
        for (int i = paths.Count - 1; i >= 0; --i)
        {
            var path = paths[i]!;
            var steps = path["steps"]!.AsArray();
            if (!steps.Any(s => Changed(s!["location"]!))) { paths.RemoveAt(i); continue; }
            required.Add((string)path["source_evidence_id"]!);
            required.Add((string)path["sink_evidence_id"]!);
            foreach (var step in steps) if ((string?)step!["evidence_id"] is {} id) required.Add(id);
            if (path["protection_evidence_ids"] is JsonArray ids) foreach (var id in ids) required.Add((string)id!);
        }
        foreach (var item in evidence)
        {
            if (!Changed(item!["location"]!) && !MutationContextChanged(item)) continue;
            required.Add((string)item["id"]!);
            if (item["related_evidence"] is JsonArray ids) foreach (var id in ids) required.Add((string)id!);
        }
        for (int i = evidence.Count - 1; i >= 0; --i)
            if (!required.Contains((string)evidence[i]!["id"]!)) evidence.RemoveAt(i);

        bool MutationContextChanged(JsonNode item) => (string?)item["rule_id"] == PythonDocument.MutationRule &&
            item["context"]?["operand_facts"] is JsonArray facts && facts.Any(fact => fact?["location"] is {} at && Changed(at));
    }

    private static JsonObject Coverage(List<SourceFile> files, EvidenceReport result, JsonArray evidence, List<string> excluded,
        bool single, JsonArray diagnostics, ScanProfile? profile)
    {
        var entries = result.Coverage.ToDictionary(c => c.Path, StringComparer.Ordinal);
        var changes = result.ImpactScope?.ChangedFiles.Select(f => f.Path).ToHashSet(StringComparer.Ordinal);
        var included = result.ImpactScope is { FullScan: false } scope
            ? (scope.IncludedFiles ?? []).Select(f => f.Path).ToHashSet(StringComparer.Ordinal) : null;
        var totals = Counts("discovered", "scanned", "ignored", "unsupported", "parse_failed");
        totals["discovered"] = files.Count;
        var languages = new JsonObject();
        var omitted = new JsonObject();
        List<JsonObject> discovered = [], context = [], parsed = [];
        List<JsonObject> parseWarnings = [];
        foreach (var file in files.OrderBy(f => f.Relative, ChangedSnapshot.PathOrder))
        {
            string path = file.Relative, ext = Path.GetExtension(path).ToLowerInvariant();
            bool outside = included != null && !included.Contains(path);
            var entry = entries.GetValueOrDefault(path);
            string? language = file.Language?.ToString().ToLowerInvariant();
            if (entry?.Status == "ignored" && result.Configurations?.ContainsKey(path) != true) language = null;
            if (entry != null && (EjsScripts.Supports(path) || VueSfc.Supports(path)) && entry.Status != "ignored") language = entry.Language;
            string? reason = null, omit = null;
            string status = "ignored";
            var phase = discovered;
            if (file.IsLink) reason = "symbolic link is not followed";
            else if (entry?.Status == "ignored") reason = entry.Detail;
            else if (entry != null && language == null)
            {
                status = entry.Status == "scanned" ? "scanned" : "secret_skipped";
                reason = entry.Detail;
            }
            else if (language != null)
            {
                bool filesOnly = outside && result.ImpactScope?.ResultPolicy == "changed_files";
                if (filesOnly) reason = "outside changed-file scope; source analysis skipped";
                else
                {
                    var metrics = (languages[language] ??= Counts("discovered", "scanned", "parse_failed", "evidence")).AsObject();
                    if (entry?.Status != "unreadable") Increment(metrics, "discovered");
                    if (outside)
                    {
                        phase = context;
                        reason = "outside impact scan scope; loaded only for project context";
                    }
                    else if (entry?.Status == "no_evidence_pass") reason = "source analysis unavailable for this language";
                    else if (entry != null)
                    {
                        phase = entry.Status == "unreadable" ? discovered : parsed;
                        bool failed = entry.Status is "parse_failed" or "unreadable";
                        status = failed ? "parse_failed" : "scanned";
                        Increment(metrics, status);
                        Increment(metrics, "evidence", entry.EvidenceCount);
                        if (!failed && VueSfc.Supports(path)) reason = entry.Detail;
                        if (failed)
                        {
                            reason = entry.Detail ?? "parser produced ERROR or missing nodes";
                            var warning = new JsonObject { ["level"] = "warning", ["message"] = reason, ["path"] = path };
                            if (phase == discovered) diagnostics.Add((JsonNode)warning);
                            else parseWarnings.Add(warning);
                        }
                    }
                }
            }
            else if (TemplateScanner.Supports(path) && outside) reason = "outside impact scan scope";
            else
            {
                string name = Path.GetFileName(path);
                switch (ext)
                {
                    case ".csproj": reason = "project manifest used for context"; break;
                    case ".as" or ".erb" or ".rbs" or ".scala" or ".swift" or ".ex" or ".exs" or ".dart" or ".lua" or ".sol":
                        status = "unsupported"; omit = "unsupported_source"; reason = "source language is not enabled in this slice"; break;
                    default:
                        if (name is ".gitignore" or ".ignore") reason = "repository ignore configuration";
                        else if (name == ".mehscan-secrets-allowlist") reason = "secret allowlist configuration";
                        else if (IsSecretOnly(name, ext) || Repository.LanguageFor(path) != null || TemplateScanner.Supports(path))
                        {
                            reason = outside ? "outside impact scan scope" : "secret scanning disabled";
                            if (!outside && Repository.JavascriptAssetReason(path, []) is {} asset) reason = asset + "; available by targeted lookup; secret scanning disabled";
                            else if (!outside && !Repository.IsNonproduction(path)) omit = "secret_scan_disabled";
                        }
                        else { reason = "non-source file"; omit = "non_source"; }
                        break;
                }
            }
            Increment(totals, status);
            if (omit != null && !single && changes?.Contains(path) != true)
            {
                string key = ext.Length == 0 || ext == Path.GetFileName(path).ToLowerInvariant() ? "(no extension)" : ext;
                Increment((omitted[key] ??= new JsonObject()).AsObject(), omit);
                continue;
            }
            JsonObject row = new() { ["path"] = path, ["status"] = status };
            if (reason != null) row["reason"] = reason;
            if (language != null) row["language"] = language;
            phase.Add(row);
        }
        foreach (var warning in parseWarnings) diagnostics.Add((JsonNode)warning);
        var surfaces = new JsonObject();
        foreach (var item in evidence) Increment(surfaces, (string)item!["capability"]!);
        var coverage = new JsonObject
        {
            ["totals"] = totals, ["languages"] = languages, ["security_surfaces"] = surfaces,
            ["files"] = new JsonArray(discovered.Concat(context).Concat(parsed).Cast<JsonNode>().ToArray()),
            ["ignored_subtrees"] = Strings(excluded.Order(ChangedSnapshot.PathOrder))
        };
        if (omitted.Count > 0) coverage["omitted_files_by_extension"] = omitted;
        AddCweCoverage(coverage, evidence, entries, profile);
        return coverage;
    }

    private static bool IsSecretOnly(string name, string ext) => name.Equals(".env", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith(".env.", StringComparison.OrdinalIgnoreCase) || name.ToLowerInvariant() is "dockerfile" or "containerfile" ||
        ext is ".json" or ".json5" or ".yaml" or ".yml" or ".toml" or ".ini" or ".cfg" or ".conf" or ".config" or ".properties" or ".xml"
            or ".env" or ".tf" or ".tfvars" or ".hcl" or ".md" or ".markdown" or ".txt" or ".sql" or ".graphql" or ".sh" or ".bash"
            or ".zsh" or ".ps1" or ".pug" or ".hbs";

    internal static JsonArray Strings(IEnumerable<string> strings) => new(strings.Select(v => (JsonNode)v).ToArray());

    private static JsonObject Counts(params ReadOnlySpan<string> names)
    {
        JsonObject counts = [];
        foreach (string key in names) counts[key] = 0;
        return counts;
    }

    private static void Increment(JsonObject counts, string key, int amount = 1) => counts[key] = ((int?)counts[key] ?? 0) + amount;

    private static void AddCweCoverage(JsonObject coverage, JsonArray evidence, Dictionary<string, EvidenceCoverage> entries, ScanProfile? profile)
    {
        Dictionary<string, (Language Language, string[] Cwes, string[] Guidance)> catalog;
        using (profile?.Measure("rule_loading")) catalog = RuleCatalog.Metadata.Value;
        var rules = catalog.Values.SelectMany(rule => rule.Cwes.Select(cwe => (cwe, rule.Language))).ToLookup(x => x.cwe, x => x.Language);
        var observed = new Dictionary<string, SortedSet<Language>>(StringComparer.Ordinal);
        int procedural = 0, unattributed = 0;
        foreach (var item in evidence)
        {
            if (catalog.ContainsKey((string)item!["rule_id"]!)) continue;
            procedural++;
            string path = (string)item["location"]!["path"]!;
            var language = Repository.LanguageFor(path) ?? (Path.GetExtension(path).ToLowerInvariant() is ".aspx" or ".ascx" or ".cshtml" ? Language.Csharp : (Language?)null);
            if (language == null && (VueSfc.Supports(path) || EjsScripts.Supports(path)) && entries.TryGetValue(path, out var entry) &&
                Enum.TryParse<Language>(entry.Language, true, out var script)) language = script;
            if (language == null) { unattributed++; continue; }
            if (item["cwe_candidates"] is not JsonArray candidates) continue;
            foreach (var value in candidates)
            {
                string cwe = (string)value!;
                if (!observed.TryGetValue(cwe, out var languages)) observed.Add(cwe, languages = []);
                languages.Add(language.Value);
            }
        }
        var rows = new JsonArray();
        foreach (string key in rules.Select(g => g.Key).Union(observed.Keys).Order(StringComparer.Ordinal))
        {
            var declared = rules[key].Distinct().Order().ToArray();
            var observedLanguages = observed.GetValueOrDefault(key) ?? [];
            JsonObject row = new() { ["cwe"] = key, ["supported_languages"] = Names(declared.Union(observedLanguages).Order()) };
            if (declared.Length > 0) row["declarative_languages"] = Names(declared);
            if (observedLanguages.Count > 0) row["observed_procedural_languages"] = Names(observedLanguages);
            rows.Add((JsonNode)row);
        }
        coverage["cwe"] = rows;
        coverage["producers"] = new JsonObject { ["loaded_declarative_rules"] = catalog.Count, ["observed_procedural_evidence"] = procedural,
            ["unattributed_procedural_evidence"] = unattributed };
        static JsonArray Names(IEnumerable<Language> languages) => Strings(languages.Select(l => l.ToString().ToLowerInvariant()));
    }
}
