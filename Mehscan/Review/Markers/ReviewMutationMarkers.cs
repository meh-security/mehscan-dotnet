using AstGrep;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static readonly string[] MutationVerbs = ["update", "delete", "remove", "destroy", "save", "persist", "assign", "invite", "revoke", "cancel", "edit", "create", "approve", "publish", "archive", "enable", "disable", "transfer", "reset"];
    private static readonly string[] MutationAttributes = ["HttpPost", "HttpPut", "HttpPatch", "HttpDelete"];

    private static Lazy<KotlinDocument.ReviewProject> ReviewKotlinProject(IEnumerable<SourceFile> files, bool material) =>
        new(() => new(files.Where(file => material || !IsReviewMaterial(file.Relative))));

    private static (List<JsonObject> Evidence, JsonObject Accounting) MutationPage(IEnumerable<SourceFile> files, JsonObject scan, int page, bool material,
        Lazy<KotlinDocument.ReviewProject>? kotlin = null)
    {
        kotlin ??= ReviewKotlinProject(files, material);
        var order = ChangedSnapshot.PathOrder;
        var groups = new List<JsonObject>();
        var existing = Objects(scan["evidence"]).ToLookup(e => Str(e["location"]!["path"])!);
        var scope = scan["impact_scope"];
        var policy = Str(scope?["result_policy"]);
        var changed = Objects(scope?["changed_files"]).ToDictionary(e => Str(e["path"])!);
        var included = Objects(scope?["included_files"]).Select(e => Str(e["path"])!).ToHashSet(StringComparer.Ordinal);
        groups.AddRange(existing.SelectMany(file => file).Where(e => Tagged(e, PythonDocument.MutationTag) &&
            (material || !IsReviewMaterial(EvidencePath(e)))));
        foreach (var file in files.Where(f => f.Language is Language.Csharp or Language.Java or Language.Kotlin || JavaScriptAnalysis.Supports(f.Language)).OrderBy(f => f.Relative, order))
        {
            if ((!material && IsReviewMaterial(file.Relative)) || new FileInfo(file.FullPath).Length > 512 * 1024 ||
                (policy is "changed_files" or "impact_scope" && !included.Contains(file.Relative)) ||
                (policy == "changed_locations" && !changed.ContainsKey(file.Relative))) continue;
            foreach (var fact in MutationMarkers(file, existing[file.Relative], kotlin))
            {
                if (policy == "changed_locations" && changed[file.Relative]["changed_lines"] is JsonArray { Count: > 0 } ranges &&
                    !ranges.Any(r => Num(r!["start"]) <= Num(fact["location"]!["end"]!["line"]) && Num(r["end"]) >= Num(fact["location"]!["start"]!["line"]))) continue;
                groups.Add(fact);
            }
        }

        int recognized = groups.Count, previous = 0;
        List<JsonObject> selected = [];
        for (int current = 0; ; current++)
        {
            var perFile = new Dictionary<string, int>();
            var perRule = new Dictionary<string, int>();
            var eligible = new List<JsonObject>();
            foreach (var fact in groups)
            {
                string path = Str(fact["location"]!["path"])!, rule = Str(fact["rule_id"])!;
                if (perFile.GetValueOrDefault(path) >= 8 || perRule.GetValueOrDefault(rule) >= 48) continue;
                perFile[path] = perFile.GetValueOrDefault(path) + 1;
                perRule[rule] = perRule.GetValueOrDefault(rule) + 1;
                eligible.Add(fact);
            }
            var queues = eligible.OrderBy(f => IsReviewMaterial(Str(f["location"]!["path"])!))
                .ThenBy(f => Str(f["location"]!["path"])!, order).ThenBy(f => Str(f["enclosing_symbol"])!, order)
                .GroupBy(f => Str(f["rule_id"])!).OrderBy(g => g.Key, order).Select(g => new Queue<JsonObject>(g)).ToArray();
            selected = [];
            while (selected.Count < 48 && queues.Any(q => q.Count > 0))
                foreach (var queue in queues)
                    if (selected.Count < 48 && queue.TryDequeue(out var fact)) selected.Add(fact);
            if (current == page || selected.Count == 0) break;
            previous += selected.Count;
            var ids = selected.Select(e => Str(e["id"])!).ToHashSet();
            groups.RemoveAll(e => ids.Contains(Str(e["id"])!));
        }
        return (selected, new() { ["page"] = page, ["recognized"] = recognized, ["previously_admitted"] = previous,
            ["admitted"] = selected.Count, ["budget_deferred"] = recognized - previous - selected.Count });
    }

    private static List<JsonObject> MutationMarkers(SourceFile file, IEnumerable<JsonObject> known, Lazy<KotlinDocument.ReviewProject> kotlin)
    {
        var results = new SortedDictionary<int, JsonObject>();
        if (file.Language == Language.Kotlin)
        {
            if (kotlin.Value.Find(file.Relative) is not {} document) return [];
            var kotlinSource = document.ReviewSource;
            foreach (var (lo, hi, symbol, effect, handlers, facts) in document.MutationSites(kotlin.Value))
            {
                if (symbol.Length == 0 || Bootstrap(symbol)) continue;
                string excerpt = Encoding.UTF8.GetString(kotlinSource.Bytes.AsSpan(lo, hi - lo));
                if (MutationEvidence(file, kotlinSource, known, lo, hi, excerpt, symbol, effect, handlers) is {} marker)
                {
                    var policy = known.Where(e => Str(e["rule_id"]) == "kotlin-method-authorization" &&
                            Str(e["enclosing_symbol"]) == symbol && Num(e["location"]?["start"]?["byte_offset"]) >= (ulong)lo &&
                            Num(e["location"]?["end"]?["byte_offset"]) <= (ulong)hi)
                        .SelectMany(e => Objects(e["context"]?["operand_facts"]))
                        .Where(e => Str(e["role"])?.StartsWith("kotlin_spring_method_security", StringComparison.Ordinal) == true)
                        .DistinctBy(WireJson).Select(e => e.DeepClone()).ToList();
                    policy.AddRange(facts.Select(f => new JsonObject {
                        ["role"] = f.Role, ["kind"] = f.Kind, ["location"] = JsonSerializer.SerializeToNode(f.Location, OutputContext.Default.Location),
                        ["value"] = f.Value, ["remaining_checks"] = ScanReport.Strings(f.RemainingChecks) }));
                    if (policy.Count != 0) marker["context"]!["operand_facts"] = new JsonArray([.. policy]);
                    results[lo] = marker;
                }
            }
            return [.. results.Values];
        }
        SourceText source;
        try { source = new(file); } catch (InvalidDataException) { return []; }
        if (JavaScriptAnalysis.Supports(file.Language)) return JavaScriptMutationMarkers(file, source, known);
        if (file.Language == Language.Java) return JavaMutationMarkers(file, source, known);
        string text = Encoding.UTF8.GetString(source.Bytes);
        if (!MutationAttributes.Any(a => text.Contains(a, StringComparison.Ordinal))) return [];
        var starts = new List<int> { 0 };
        for (int i = 0; i < source.Bytes.Length - 1; i++) if (source.Bytes[i] == '\n') starts.Add(i + 1);
        int End(int i) => i + 1 < starts.Count ? starts[i + 1] : source.Bytes.Length;
        string Lines(int i, int j) => Encoding.UTF8.GetString(source.Bytes, starts[i], End(j) - starts[i]);
        var tree = new SyntaxTree(Language.Csharp, source.Bytes);
        string NodeText(int n) => Encoding.UTF8.GetString(tree.Text(n));
        for (int m = 0; m < tree.Count; m++)
        {
            if (tree.KindName(m) != "method_declaration" || tree.Field(m, "body") < 0) continue;
            int name = tree.Field(m, "name");
            if (name < 0) continue;
            string symbol = NodeText(name);
            if (Bootstrap(symbol)) continue;
            int last = Math.Min(starts.Count - 1, Math.Min(source.Locate(tree[m].End, tree[m].End).Start.Line - 1,
                source.Locate(tree[name].Start, tree[name].Start).Start.Line + 118));
            foreach (int list in tree.Children(m).Where(n => tree.KindName(n) == "attribute_list"))
            {
                bool IsMutation(int n)
                {
                    int field = tree.Field(n, "name");
                    if (tree.KindName(n) != "attribute" || field < 0) return false;
                    string value = NodeText(field);
                    return MutationAttributes.Contains(value.EndsWith("Attribute", StringComparison.Ordinal) ? value[..^9] : value);
                }
                if (!tree.Children(list).Any(IsMutation)) continue;
                int first = source.Locate(tree[list].Start, tree[list].Start).Start.Line - 1;
                if (!MutationAttributes.Any(a => Lines(first, first).TrimStart().StartsWith("[" + a, StringComparison.Ordinal))) continue;
                int declaration = -1;
                for (int i = first + 1; i < Math.Min(first + 8, starts.Count); i++)
                {
                    string? apparent = MutationDefinition(Lines(i, i));
                    if (apparent == null) continue;
                    if (!Bootstrap(apparent)) declaration = i;
                    break;
                }
                if (declaration < 0) continue;
                int depth = 0, end = declaration; bool opened = false;
                for (; end < Math.Min(declaration + 119, starts.Count - 1); end++)
                {
                    foreach (char c in Lines(end, end))
                        if (c is '{' or '[' or '(') { opened = true; depth++; }
                        else if (opened && c is '}' or ']' or ')') depth--;
                    if (depth <= 0 && Lines(end + 1, end + 1).TrimStart().StartsWith('{')) continue;
                    if (!opened || depth <= 0) break;
                }
                if (MutationEffect(Lines(first, end)) == null) continue;
                string excerpt = Lines(first, last);
                if (MutationEffect(excerpt) is not {} effect) continue;
                var handlers = MutationHandlers(excerpt, symbol);
                if (MutationEvidence(file, source, known, starts[first], End(last), excerpt, symbol, effect, handlers) is {} fact)
                    results[first] = fact;
            }
        }
        return [.. results.Values];
    }

    private static string[] MutationHandlers(string excerpt, string symbol)
    {
        return excerpt.Split('(').Take(64).Select(s => MarkerToken().Match(s.TrimEnd()).Value)
                    .Where(s => s.Length is >= 3 and <= 96 && !char.IsAsciiLetterUpper(s[0]) && s != symbol && MutationVerbs.Any(v => s.Contains(v, StringComparison.OrdinalIgnoreCase)))
                    .Where(s => !GenericMutation(s.ToLowerInvariant())).Distinct().Order(ChangedSnapshot.PathOrder).Take(6).ToArray();
    }

    private static JsonObject? MutationEvidence(SourceFile file, SourceText source, IEnumerable<JsonObject> known,
        int lo, int hi, string excerpt, string symbol, string effect, string[] handlers)
    {
        string operation = (symbol + " " + string.Join(' ', handlers)).ToLowerInvariant();
        bool credentials = new[] { "password", "passwd", "passcode", "credential", "mfa", "totp", "authenticator", "recoverycode", "recovery_code", "apikey", "api_key" }.Any(operation.Contains);
        bool recovery = operation.Contains("reset") || operation.Contains("recover") || excerpt.Contains("forgot password", StringComparison.OrdinalIgnoreCase);
        string[] cwes = credentials ? [recovery ? "CWE-640" : "CWE-620"] : ["CWE-862", "CWE-639"];
        if (known.Any(e => Str(e["kind"]) is "sink" or "sensitive_operation" or "security_configuration" && !Words(e,"tags").Contains("review:source-flow-required") &&
            Num(e["location"]!["start"]!["byte_offset"]) < (ulong)hi && Num(e["location"]!["end"]!["byte_offset"]) > (ulong)lo && Words(e,"cwe_candidates").Intersect(cwes).Any())) return null;
        var location = JsonSerializer.SerializeToNode(source.Locate(lo,hi), OutputContext.Default.Location)!;
        JsonObject Capture(string value) => new() { ["text"] = value, ["location"] = location.DeepClone() };
        var captures = new JsonObject { ["effect"] = Capture(effect), ["operation"] = Capture(symbol) };
        for (int i = 0; i < handlers.Length; i++) captures["related_handler_" + (i + 1)] = Capture(handlers[i]);
        string rule = credentials ? "framework-credential-lifecycle-review-marker" : "framework-authorization-review-marker";
        return new() { ["id"] = EvidenceId.Hash("ev-", $"{file.Relative}\0{rule}\0{lo}\0{hi}"), ["rule_id"] = rule,
            ["kind"] = "sensitive_operation", ["capability"] = credentials ? "authentication" : "authorization", ["location"] = location,
            ["enclosing_symbol"] = symbol, ["captures"] = captures, ["cwe_candidates"] = ScanReport.Strings(cwes),
            ["tags"] = ScanReport.Strings(credentials ? ["review-admission-marker", "review-invariant:credential-lifecycle", "credential-lifecycle-review-marker", "server-trust-state-change", "verify-subject-proof-and-transition"] :
                ["review-admission-marker", "review-invariant:action-resource-authorization", "authorization-review-marker", "server-mutation", "verify-action-resource-policy"]),
            ["confidence"] = "medium", ["provenance"] = new JsonObject { ["resolution"] = "textual", ["engine"] = "bounded server mutation classifier", ["rule_version"] = 1 },
            ["context"] = new JsonObject { ["comment"] = false } };
    }

    private static int DefinitionEnd(string[] lines, int start, int max)
    {
        int depth = 0, last = Math.Min(lines.Length - 1, start + max - 1);
        bool opened = false;
        for (int i = start; i <= last; i++)
        {
            foreach (char c in lines[i])
            {
                if (c is '{' or '[' or '(') { depth++; opened = true; }
                else if (opened && c is '}' or ']' or ')') depth--;
            }
            if (depth <= 0 && i + 1 < lines.Length && lines[i + 1].TrimStart().StartsWith('{')) continue;
            if (!opened || depth <= 0) return i;
        }
        return last;
    }

    private static bool Bootstrap(string name) => name.ToLowerInvariant().Replace("_","").Replace("-","").Replace("$","") is
        "login" or "signin" or "signup" or "register" or "registration" or "logout" or "signout" or "registeruser" or "loginuser";

    [GeneratedRegex(@"[a-zA-Z0-9_$]+$")]
    private static partial Regex MarkerToken();

    private static string? MutationDefinition(string line)
    {
        line = line.Trim();
        int open = line.IndexOf('(');
        if (open < 1 || line[0] is '@' or '#' or '/' or '*' || line.Contains(" class ")) return null;
        string prefix = line[..open].TrimEnd(), token = MarkerToken().Match(prefix).Value;
        if (token.Length == 0) return null;
        if (MutationVerbs.Any(v => token.Contains(v, StringComparison.OrdinalIgnoreCase))) return token;
        if (token.Length is < 3 or > 96 || prefix.Contains('=') || prefix.Length == token.Length) return null;
        if (new[] { "public ", "private ", "protected ", "internal " }.Any(prefix.StartsWith)) return token;
        return !line.Contains('=') && !line.EndsWith(';') && !new[] { "if ", "for ", "while ", "switch ", "catch ", "return ", "throw ", "new " }.Any(line.StartsWith) ? token : null;
    }

    private static bool GenericMutation(string name) => name.Contains("schema") || name is "create" or "created" or "update" or "updated" or "delete" or "deleted" or
        "remove" or "removed" or "save" or "saved" or "persist" or "edit" or "edited" or "destroy" or "destroyed" or "createform" or "createformbuilder" or "createquerybuilder" or "createvalidator" or "createview";

    private static string? MutationEffect(string text)
    {
        string lower = text.ToLowerInvariant();
        if (new[] { "delete", "destroy", "remove" }.Any(lower.Contains)) return "delete";
        if (new[] { "permission", "invitation", "member", "grant", "revoke" }.Any(lower.Contains)) return "authorization-change";
        return new[] { "update", "save", "persist", "flush", "insert", "create", "approve", "publish", "archive", "enable", "disable", "transfer", "cancel", "reset" }.Any(lower.Contains) ? "update" : null;
    }
}
