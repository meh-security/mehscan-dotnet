using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static readonly string[] AdmissionDispositions = ["path_owned", "observation_admitted", "safely_suppressed", "duplicate_superseded", "inventory_only", "context_only", "excluded_review_material", "unclassified"];

    public static JsonObject CreateInventory(string root, string output, bool material, ChangeRequest? changes, string? key, string? sourceKey, out TimeSpan scanTime, ScanProfile? timing = null)
    {
        root = BoundRoot(root);
        var cache = InitialInventory(root, material, changes, key, sourceKey, out scanTime, timing: timing);
        WriteNewInventory(output, root, cache, InventoryFingerprint(cache), allowExisting: true);
        return new() { ["overview"] = Path.Combine(output, "overview.json"), ["inventory"] = Path.Combine(output, "inventory.json"), ["review_count"] = cache["entries"]!.AsArray().Count };
    }

    private static JsonObject InitialInventory(string root, bool material, ChangeRequest? changes, string? key, string? sourceKey, out TimeSpan scanTime, ReviewJobInputs? job = null, ScanProfile? timing = null)
    {
        var repository = new Repository(root);
        if (job == null && key == null && sourceKey == null && changes == null && Directory.Exists(root))
        {
            bool git = false;
            for (var dir = new DirectoryInfo(root); dir != null; dir = dir.Parent)
                if (Path.Exists(Path.Combine(dir.FullName, ".git"))) { git = true; break; }
            if (!git) key = "mehscan-local-folder:v1:" + Digest(root);
        }
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var scan = ScanReport.Read(repository, false, Math.Min(32, Environment.ProcessorCount), changes, timing, includeReviewQuestions: true);
        scanTime = System.Diagnostics.Stopwatch.GetElapsedTime(started);
        job?.Profile?.Finish("scan");
        scan["root"] = root;
        scan = FindingContract.ReadInventory(JsonSerializer.SerializeToElement(scan, OutputContext.Default.JsonObject), "ScanResult");
        var files = repository.Discover().ToDictionary(f => f.Relative);
        var catalog = SourceCatalog(root, files.Values, key, sourceKey, out var fingerprint);
        var cache = new JsonObject { ["identity_catalog"] = catalog, ["schema_version"] = "38", ["portable_input_fingerprint"] = true,
            ["source_fingerprint"] = fingerprint, ["include_review_material"] = material, ["scan"] = scan };
        if (HasAnalyzedRust(scan["coverage"]!["languages"]!["rust"]))
            cache["rust_configuration_revision"] = RustSourceScanner.ReviewRevision;
        if (scan["coverage"]!["languages"]!["cpp"] != null)
            cache["cpp_effect_revision"] = NativeEvidence.ReviewRevision;
        job?.Profile?.Finish("source_load");
        BuildReviewEntries(files, scan, catalog, cache, material, job);
        return FindingContract.ReadInventory(JsonSerializer.SerializeToElement(cache, OutputContext.Default.JsonObject));
    }

    private static string EvidencePath(JsonNode e) => Str(e["location"]!["path"])!;
    private static string GroupSymbol(JsonNode e) => Str(e["enclosing_symbol"]) ?? $"line-{e["location"]!["start"]!["line"]}-{e["location"]!["start"]!["column"]}";
    private static bool ReviewBoundary(JsonObject e) => Str(e["kind"]) is "sink" or "sensitive_operation" or "security_configuration" &&
        Words(e,"cwe_candidates").Any() && !Tagged(e, PythonDocument.MutationTag);

    private static void BuildReviewEntries(Dictionary<string, SourceFile> files, JsonObject scan, JsonObject catalog, JsonObject inventory, bool material, ReviewJobInputs? job = null, int markerPage = 0)
    {
        var order = ChangedSnapshot.PathOrder;
        var observations = Objects(scan["evidence"]).ToArray();
        var sourceFiles = new Lazy<HashSet<string>>(() => observations.Where(e => Str(e["kind"]) == "source")
            .Select(EvidencePath).ToHashSet(StringComparer.Ordinal));
        var byId = observations.ToDictionary(e => Str(e["id"])!);
        var groups = observations.Where(e => Str(e["kind"]) != "secret").ToLookup(e => (EvidencePath(e), GroupSymbol(e)));
        var candidates = Objects(ScanCandidates.Build(scan)["candidates"]).ToArray();
        var selectedModelPredicates = candidates.Where(PhpSelectedModelWrite).SelectMany(candidate =>
            Objects(candidate["steps"]).Where(step => Str(step["symbol"]) == PhpDocument.WrittenModelSelector)
                .Select(step => (Source: Str(candidate["source"]?["id"]), Location: step["location"]!
                    .Deserialize(OutputContext.Default.Location)!)))
            .Select(item => (item.Source, EvidenceId.For(item.Location.Path, PhpDocument.ModelSelector.Id,
                item.Location.Start.ByteOffset, item.Location.End.ByteOffset))).ToHashSet();
        if (job != null)
        {
            job.Files = files;
            foreach (var file in Objects(scan["coverage"]?["files"]))
                if (Str(file["path"]) is {} path && (VueSfc.Supports(path) || EjsScripts.Supports(path)) && Str(file["language"]) is {} language)
                    job.EmbeddedLanguages[path] = language;
            job.Evidence = byId;
            job.Recognized = candidates.Length;
        }
        var pathSinks = candidates.ToLookup(e => EvidencePath(e["sink"]!));
        var allUsed = new HashSet<string>();
        var pathOwned = new HashSet<string>();
        var connected = candidates.Where(c => Str(c["state"]) is "direct" or "propagated").Select(c => Str(c["sink"]!["id"])!).ToHashSet();
        var dispositions = new Dictionary<string, string>();
        var entries = new List<JsonObject>();
        var subjects = catalog["subjects"]!.AsObject();
        var indexes = new Dictionary<string, ReviewOperationIdentity>();
        ReviewOperationIdentity Index(string path) => indexes.TryGetValue(path, out var index) ? index : indexes[path] = new(files[path]);
        var sources = new Dictionary<string, SourceText>();
        SourceText Source(string path) => sources.TryGetValue(path, out var text) ? text : sources[path] = new(files[path]);

        var jsReview = new Lazy<JavaScriptReviewOperands>(() => new(files, Source));
        var yamlManifests = new Dictionary<string, bool>(StringComparer.Ordinal);
        bool DefaultDataYaml(JsonObject anchor)
        {
            if (!Tagged(anchor, "js-yaml:default-schema")) return false;
            string? directory = Path.GetDirectoryName(EvidencePath(anchor));
            while (directory != null)
            {
                string manifest = directory.Length == 0 ? "package.json" : directory + "/package.json";
                if (files.ContainsKey(manifest))
                {
                    if (!yamlManifests.TryGetValue(manifest, out bool dataOnly))
                    {
                        try { dataOnly = NodeYamlReview.DeclaresVersionFour(Source(manifest).Bytes); }
                        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { dataOnly = false; }
                        yamlManifests[manifest] = dataOnly;
                    }
                    return dataOnly;
                }
                directory = directory.Length == 0 ? null : Path.GetDirectoryName(directory);
            }
            return false;
        }

        bool FixedJavaScriptOperand(JsonObject anchor)
        {
            string? role = Str(anchor["capability"]) switch
            {
                "browser_navigation" => "destination",
                "outbound_network_request" when Str(anchor["context"]?["runtime_environment"]) == "browser" &&
                    !Tagged(anchor, "outbound-request:unresolved-client-options") && !Tagged(anchor, "outbound-request:unresolved-proxy-policy") => "endpoint",
                "html_output" when Str(anchor["rule_id"]) is "javascript-html-output" or "typescript-html-output" or "tsx-html-output" => "content",
                _ => null
            };
            string path = EvidencePath(anchor);
            if (role == null || !JavaScriptAnalysis.Supports(files[path].Language) || anchor["captures"]?[role]?["location"] is not {} location) return false;
            return jsReview.Value.Document(path)?.FixedReviewOperand(role, checked((int)Num(location["start"]!["byte_offset"])!.Value),
                checked((int)Num(location["end"]!["byte_offset"])!.Value), jsReview.Value) == true;
        }

        foreach (var candidate in candidates.OrderBy(c => IsReviewMaterial(Str(c["primary_location"]!["path"])!)))
        {
            string sink = Str(candidate["sink"]!["id"])!, producer = Str(candidate["source"]!["id"])!;
            var used = Objects(candidate["protections"]).Select(p => Str(p["id"])!).Append(sink).Append(producer).ToArray();
            allUsed.UnionWith(used);
            var anchor = byId[sink];
            if ((!material && IsReviewMaterial(EvidencePath(anchor))) || NativeInventoryOnly(anchor, linkedPath: true) ||
                DefaultDataYaml(anchor) || OnlyInventory(anchor, true, connected.Contains(sink), Source) ||
                ClosedOperand(anchor) != null || IsNativeRule(Str(anchor["rule_id"])) && Str(candidate["state"]) == "protected")
            {
                if (job != null) job.Excluded++;
                continue;
            }
            if (QueryOnlyRedirect(candidate, byId[producer], anchor, files)) continue;
            pathOwned.UnionWith(used);
            if (Str(anchor["rule_id"]) == PhpDocument.ModelSelector.Id && selectedModelPredicates.Contains((producer, sink)))
                continue;
            string id = "review-" + Str(candidate["id"])![5..];
            if (job != null) job.Paths.Add(id, candidate);
            subjects[id] = PathSubject(catalog, candidate, Index);
            var entry = InventoryEntry(anchor, id, "path", Str(candidate["state"])!, Str(anchor["enclosing_symbol"]));
            entry["cwe_candidates"] = Copy(candidate["cwe_candidates"]);
            if (Str(candidate["state"]) == "protected" && files[EvidencePath(anchor)].Language == AstGrep.Language.Python)
                entry["value_hint"] = new JsonObject { ["reason"] = "bound_control_context_research", ["target"] = EvidencePath(anchor),
                    ["assumption"] = "Verify the bound control and the effective runtime context for this operand." };
            else if (Str(anchor["rule_id"]) is PythonDocument.DjangoResource or PythonDocument.AlchemyResource &&
                !Words(anchor, "tags").Any(tag => tag is "operation:update" or "operation:delete" or "operation:aupdate" or "operation:adelete"))
                entry["value_hint"] = new JsonObject { ["reason"] = "orm_selector_research", ["target"] = EvidencePath(anchor),
                    ["assumption"] = "Trace the looked-up resource to its response or write and verify the caller's applicable policy." };
            else if (PhpSelectedModelWrite(candidate))
                entry["value_hint"] = new JsonObject { ["reason"] = "php_selected_model_write_context", ["target"] = EvidencePath(anchor),
                    ["assumption"] = "Verify the route binding or lookup, the selected model's identity, and the authorization for its write." };
            else if (Tagged(anchor, PhpDocument.QuerySelectorResearch))
                entry["value_hint"] = new JsonObject { ["reason"] = "php_structured_selector_context", ["target"] = EvidencePath(anchor),
                    ["assumption"] = "Verify the full Eloquent predicate, actor scope and authorization for this structured selector." };
            else if (Str(anchor["rule_id"]) == PhpDocument.ModelFill.Id && Tagged(byId[producer], PhpDocument.ValidatedRequestInput))
                entry["value_hint"] = new JsonObject { ["reason"] = "php_validated_attribute_context", ["target"] = EvidencePath(anchor),
                    ["assumption"] = "Verify the request validation rules, model fillable fields and field-level authorization." };
            entries.Add(entry);
        }

        var remaining = new List<(JsonObject Anchor, int Priority)>();
        foreach (var group in groups)
        {
            var local = group.OrderBy(e => Num(e["location"]!["start"]!["byte_offset"])).ThenBy(e => Str(e["rule_id"])!, order).ToArray();
            bool source = local.Any(e => Str(e["kind"]) == "source");
            foreach (var anchor in local.Where(ReviewBoundary))
            {
                string id = Str(anchor["id"])!;
                bool sink = Str(anchor["kind"]) == "sink", covered = allUsed.Contains(id);
                string path = EvidencePath(anchor);
                bool exactQuerySite = Str(anchor["capability"]) == "database_query" &&
                    (files[path].Language is AstGrep.Language.Java or AstGrep.Language.Python or AstGrep.Language.Php or AstGrep.Language.Go or AstGrep.Language.Rust or AstGrep.Language.C or AstGrep.Language.Cpp || Tagged(anchor, CsharpDocument.SqlOperandResearchTag) ||
                     Tagged(anchor, JavaScriptDocument.SdkQueryResearchTag) && Words(anchor, "cwe_candidates").SequenceEqual(["CWE-89"]));
                bool duplicate = covered || (sink && CoveredByPath(anchor, pathSinks[path], exactQuerySite)) || Superseded(anchor, local);
                bool suppressed = duplicate || FixedOperand(anchor) || FixedJavaScriptOperand(anchor) || (Str(anchor["rule_id"]) == "csharp-cookie-httponly-flag" && CaptureText(anchor, "http_only") == "true");
                bool requiresPath = Str(anchor["rule_id"]) == CsharpDocument.RenderedLog || Tagged(anchor, "review-admission:source-sink-required") || sink &&
                    Str(anchor["capability"]) is ("filesystem_read" or "filesystem_write") && JavaScriptAnalysis.Supports(files[EvidencePath(anchor)].Language);
                bool standalone = !suppressed && !requiresPath;
                bool selected = pathOwned.Contains(id) || standalone && sink && source;
                bool onlyInventory = NativeInventoryOnly(anchor, pathOwned.Contains(id)) || DefaultDataYaml(anchor) ||
                    OnlyInventory(anchor, selected || pathSinks[EvidencePath(anchor)].Any(c => Str(c["sink"]!["id"]) == id), connected.Contains(id), Source);
                string disposition;
                if (pathOwned.Contains(id)) disposition = "path_owned";
                else if (IsReviewMaterial(EvidencePath(anchor)) && !material && (covered || standalone && !onlyInventory)) disposition = "excluded_review_material";
                else if (onlyInventory) disposition = "inventory_only";
                else if (covered) disposition = "safely_suppressed";
                else if (duplicate) disposition = "duplicate_superseded";
                else if (suppressed) disposition = "safely_suppressed";
                else if (requiresPath) disposition = "inventory_only";
                else { disposition = "observation_admitted"; remaining.Add((anchor, sink ? source ? 0 : 2 : 1)); }
                if (job != null && standalone && !onlyInventory)
                {
                    job.Recognized++;
                    if (!material && IsReviewMaterial(EvidencePath(anchor))) job.Excluded++;
                }
                dispositions[id] = disposition;
            }
        }

        var (markers, accounting) = MutationPage(files.Values, scan, markerPage, material);
        if (job != null)
        {
            foreach (var marker in markers) job.Evidence.TryAdd(Str(marker["id"])!, marker);
            job.Recognized += markers.Count + (int)accounting["previously_admitted"]! + (int)accounting["budget_deferred"]!;
        }
        remaining.AddRange(markers.Select(e => (e, 1)));
        foreach (var (anchor, priority) in remaining.OrderBy(x => IsReviewMaterial(EvidencePath(x.Anchor))).ThenBy(x => x.Priority)
            .ThenBy(x => EvidencePath(x.Anchor), order).ThenBy(x => GroupSymbol(x.Anchor), order))
        {
            string path = EvidencePath(anchor), symbol = GroupSymbol(anchor), id = ObservationId(path, symbol, Str(anchor["id"])!);
            subjects[id] = QuestionSubject(Index(path), catalog, anchor);
            string strength = priority switch { 0 => "source_sink_cooccurrence", 1 => "operation", _ => "sink" };
            var entry = InventoryEntry(anchor, id, "observation", strength, symbol);
            if (Str(anchor["rule_id"]) == "vue-sfc-v-html-output" && !sourceFiles.Value.Contains(path) &&
                !Objects(anchor["context"]?["operand_facts"]).Any(fact => Str(fact["kind"]) is "local_call_argument" or "local_operand_origin"))
                entry["value_hint"] = new JsonObject { ["reason"] = "frontend_html_producer_research", ["target"] = path,
                    ["assumption"] = "Trace the raw HTML expression to its producer and verify whether any untrusted input or stored content reaches it." };
            entries.Add(entry);
        }
        Disambiguate(catalog);
        foreach (var entry in entries) entry["identity"] = Pick(subjects[Str(entry["review_id"])!], "anchor_id","occurrence_key","subject_key","continuity");
        inventory["marker_admission"] = accounting;
        inventory["admission_audit"] = AdmissionAudit(observations.Where(ReviewBoundary), dispositions);
        inventory["entries"] = MapObjects(entries);
    }

    private static bool PhpSelectedModelWrite(JsonObject candidate) =>
        Str(candidate["provenance"]?["engine"]) == PhpDocument.ModelWritePath;

    private static JsonObject InventoryEntry(JsonObject anchor, string id, string kind, string strength, string? symbol)
    {
        var entry = Pick(anchor, "rule_id", "capability", "cwe_candidates");
        entry["review_id"] = id;
        entry["review_kind"] = kind;
        entry["path"] = EvidencePath(anchor);
        entry["line"] = Copy(anchor["location"]!["start"]!["line"]);
        entry["symbol"] = symbol;
        entry["evidence_strength"] = strength;
        var operands = new List<JsonObject>();
        foreach (var fact in Objects(anchor["context"]?["operand_facts"]))
        {
            string? type = Str(fact["kind"]), role = Str(fact["role"]);
            if (type is "immutable_filesystem_operand" or "shared_outbound_destination" or "shared_filesystem_producer" && Words(fact, "remaining_checks").Contains("partial_semantic_context")) continue;
            operands.Add(type == "semantic_definition" || type == "local_operand_origin" && Str(anchor["rule_id"]) == "php-html-output" ||
                role is "resource_operation" or "resource_execution_context" or "outbound_operation" or "query_operation" or "template_operation" ?
                Pick(fact, "kind", "value", "location", "role") : Pick(fact, "kind", "value"));
        }
        if (operands.Count > 0) entry["operand_facts"] = MapObjects(operands);
        if (Tagged(anchor, JavaScriptDocument.ConditionalNoSqlResearchTag))
            entry["value_hint"] = new JsonObject { ["reason"] = "conditional_nosql_operand_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Comprehensive follow-up needs to verify the values returned by each reachable branch and how the database API interprets the predicate." };
        else if (Tagged(anchor, PhpDocument.EncodingContextResearch) &&
            (kind == "observation" || !Tagged(anchor, PhpDocument.ContextSensitiveOutput)))
            entry["value_hint"] = new JsonObject { ["reason"] = "php_relationship_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Verify the encoding arguments and the final response context for this value." };
        else if (kind == "observation" && Str(anchor["rule_id"]) == "php-file-inclusion" &&
            (Tagged(anchor, PhpDocument.FixedInclude) || Tagged(anchor, PhpDocument.WritableInclude)))
            entry["value_hint"] = new JsonObject { ["reason"] = "php_relationship_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = Tagged(anchor, PhpDocument.WritableInclude)
                    ? "Verify the cited writer's authority, content provenance and ordering relative to this include."
                    : "Review assumes the repository target remains trusted and matches the deployed code." };
        else if (kind == "observation" && (Tagged(anchor, PhpDocument.RelationshipResearch) ||
            Str(anchor["rule_id"]) == "php-file-inclusion" || Str(anchor["rule_id"]) == "php-html-output" &&
                (Tagged(anchor, PhpDocument.BladeOutput) || !Tagged(anchor, PhpDocument.ContextSensitiveOutput))))
            entry["value_hint"] = new JsonObject { ["reason"] = "php_relationship_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Verify the bound producer, relationship to request input and effective execution context." };
        else if (Tagged(anchor, PhpDocument.SymfonyWriteResearch))
            entry["value_hint"] = new JsonObject { ["reason"] = "mutation_authorization_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Verify the saved entity, the caller's authority, and the effective route and form controls." };
        else if (kind == "observation" && (Tagged(anchor, JavaScriptDocument.SdkQueryResearchTag) || Tagged(anchor, JavaDocument.OperandResearchTag) ||
                 Tagged(anchor, CsharpDocument.SqlOperandResearchTag) || Tagged(anchor, GoDocument.SqlResearchTag) ||
                 Tagged(anchor, RustDocument.SqlResearchTag) || Tagged(anchor, NativeDocument.SqlResearchTag) ||
                 Tagged(anchor, PythonDocument.SqlExpressionResearch) || Tagged(anchor, PythonDocument.NoSqlResearch) ||
                 Tagged(anchor, PhpDocument.SqlTextResearch)))
            entry["value_hint"] = new JsonObject { ["reason"] = "sdk_query_operand_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Trace the exact query operand through its caller, helper, or branch to determine whether input can alter query structure." };
        else if (kind == "observation" && Str(anchor["rule_id"]) == JavaDocument.UnresolvedUrlConnectionRule)
            entry["value_hint"] = new JsonObject { ["reason"] = "outbound_endpoint_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Trace the captured connection to its producer and resolve the destination and connection policy." };
        else if (kind == "observation" && Tagged(anchor, RustDocument.HttpResearchTag))
            entry["value_hint"] = new JsonObject { ["reason"] = "outbound_endpoint_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Resolve the destination and client policy of the captured request builder before assessing the dispatch." };
        else if (Tagged(anchor, PythonDocument.MutationTag))
            entry["value_hint"] = new JsonObject { ["reason"] = "mutation_authorization_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Trace the selected resource and the caller's authority for the bound write. The registration and write call establish the review boundary." };
        else if (Str(anchor["rule_id"]) == PythonDocument.UnspecifiedYaml)
            entry["value_hint"] = new JsonObject { ["reason"] = "yaml_loader_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Resolve the installed YAML API version and the effective loader for this operand." };
        else if (kind == "observation" && PythonDocument.FilesystemProducerResearch(Str(anchor["rule_id"]), Str(anchor["symbol_resolution"]?["canonical"])))
            entry["value_hint"] = new JsonObject { ["reason"] = "filesystem_path_producer_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Trace the path to its producer and verify the configured root, caller control, and containment." };
        else if (kind == "observation" && Str(anchor["rule_id"]) is PythonDocument.DjangoResource or PythonDocument.AlchemyResource)
            entry["value_hint"] = new JsonObject { ["reason"] = "orm_selector_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Trace the queryset selector and verify the effective permission and owner or tenant policy." };
        else if (Tagged(anchor, PythonDocument.RuntimePolicyResearch))
            entry["value_hint"] = new JsonObject { ["reason"] = "runtime_policy_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Verify the effective runtime configuration and the application or deployment boundary that owns this control." };
        else if (kind == "observation" && Tagged(anchor, PythonDocument.TemplateContextResearch))
            entry["value_hint"] = new JsonObject { ["reason"] = "frontend_html_producer_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Trace the template context value to its producer and verify the effective template, escaping, and output context." };
        else if (MediumImpactHint(anchor) is {} hint) entry["value_hint"] = hint;
        else if (strength == "sink" && Str(anchor["rule_id"]) == "csharp-filesystem-read" &&
            Str(anchor["symbol_resolution"]?["canonical"]) is "System.IO.Directory.GetFiles" or "System.IO.Directory.GetDirectories" or "System.IO.Directory.EnumerateFiles")
            entry["value_hint"] = new JsonObject { ["reason"] = "recursive_filesystem_root_research", ["target"] = EvidencePath(anchor),
                ["assumption"] = "Unconnected recursive/option-selected enumeration retains a Comprehensive root/export question. Review an actual content, export or sensitive disclosure consumer; no root containment or safe verdict is inferred." };
        return entry;
    }

    private static JsonObject AdmissionAudit(IEnumerable<JsonObject> boundary, Dictionary<string, string> dispositions)
    {
        var order = ChangedSnapshot.PathOrder;
        var classified = boundary.OrderBy(e => FindingContract.FamilyOrder.Value[Str(e["capability"])!])
            .ThenBy(e => System.Array.IndexOf(AdmissionDispositions, dispositions[Str(e["id"])!])).ThenBy(EvidencePath,order)
            .ThenBy(e => Num(e["location"]!["start"]!["line"])).ThenBy(e => Str(e["rule_id"])!,order).ThenBy(e => Str(e["id"])!,order)
            .Select(e =>
            {
                var row = Pick(e,"rule_id","capability","location");
                row["evidence_id"] = Copy(e["id"]);
                row["disposition"] = dispositions[Str(e["id"])!];
                if (ClosedOperand(e) is {} fact) row["operand_fact"] = fact.DeepClone();
                return row;
            }).ToArray();
        var counts = new List<JsonObject>();
        var excluded = new List<JsonObject>();
        foreach (var g in classified.GroupBy(e => (Str(e["capability"])!,Str(e["disposition"])!)))
        {
            counts.Add(new() { ["capability"] = g.Key.Item1, ["disposition"] = g.Key.Item2, ["count"] = g.Count() });
            if (excluded.Count < 64 && g.Key.Item2 is not ("path_owned" or "observation_admitted")) excluded.Add((JsonObject)g.First().DeepClone());
        }
        return new() { ["classified_boundary_count"] = classified.Length, ["counts"] = MapObjects(counts), ["excluded_examples"] = MapObjects(excluded),
            ["closed_operands"] = MapObjects(classified.Where(e => Str(e["disposition"]) == "safely_suppressed" && e["operand_fact"] != null)) };
    }
}
