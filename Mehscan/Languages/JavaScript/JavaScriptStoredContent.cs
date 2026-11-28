namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string ModelAssignmentTag = "model-lookup-assignment";

    internal IEnumerable<(string Path, string Module, string Export, JavaScriptTransform Format)> FixedFormats()
    {
        if (!moduleNames.Contains("crypto")) yield break;
        for (int fn = 1; fn < tree.Count; fn++)
        {
            if (Kind(fn) != "arrow_function" || Kind(tree[fn].Parent) != "variable_declarator" || !tree.Ancestors(fn).Take(3).Any(i => Kind(i) == "export_statement")) continue;
            int digest = Field(fn, "body"), update = Field(Callee(digest), "object"), hash = Field(Callee(update), "object");
            if (Text(Field(Callee(digest), "property")) != "digest" || Children(Field(digest, "arguments")).ToArray() is not [int format] ||
                QuotedRoute(format) != "hex" || Text(Field(Callee(update), "property")) != "update" || Children(Field(update, "arguments")).ToArray() is not [int value] ||
                Resolve(Member(Callee(hash)), hash).Name != "crypto.createHash" || Parameters(fn) is not [int arg] || Text(value) != Text(arg)) continue;
            string? algorithm = QuotedRoute(Children(Field(hash, "arguments")).FirstOrDefault(-1))?.ToLowerInvariant();
            int length = algorithm switch { "md5" => 32, "sha1" => 40, "sha224" => 56, "sha256" => 64, "sha384" => 96, "sha512" => 128, _ => 0 };
            if (length != 0) yield return (path, ModuleKey(path), FunctionName(fn), new("lowercase_hexadecimal", length, algorithm!));
        }
    }

    internal void ApplyFixedFormats(Dictionary<(string, string), JavaScriptTransform> formats, JavaScriptImports imports)
    {
        if (formats.Count == 0) return;
        foreach (int call in calls)
        {
            if (!ValidSite(call) || Children(Field(call, "arguments")).ToArray() is not [int arg]) continue;
            string observed = Member(Callee(call));
            var target = Resolve(observed, call);
            if (target.Name == null || Lookup(observed.Split('.')[0], call)?.Target == null) continue;
            string? module = moduleNames.Where(m => target.Name.StartsWith(m + ".", StringComparison.Ordinal)).MaxBy(m => m.Length);
            if (module == null) continue;
            string name = target.Name[(module.Length + 1)..];
            foreach (string key in imports.Candidates(path, module).Select(ModuleKey).SelectMany(k => new[] { k, k + "/index" }))
            {
                if (!formats.TryGetValue((key, name), out var format)) continue;
                Procedural(call, "fixed-format-transform", "sanitizer", "fixed_format_transform", new() { ["value"] = arg }, [],
                    ["value-transform", "fixed-width", "lowercase-hexadecimal-output"], "high", "ast-grep 0.45.1 + project-fixed-format-summary",
                    new(key + "." + name, observed, observed.Contains('.') ? "alias" : "imported_namespace", "high"));
                var site = (Label + "-fixed-format-transform", call);
                var item = observations[site];
                observations[site] = item with { Context = item.Context with { ValueTransform = format } };
                break;
            }
        }
    }

    private void CollectStoredContent()
    {
        for (int n = 1; n < tree.Count; n++)
        {
            if (Kind(n) != "member_expression" || Text(Field(n, "property")) != "username") continue;
            int receiver = Field(n, "object");
            if (Kind(receiver) != "identifier" || Lookup(Text(receiver), receiver) is not {} binding || Scope(binding.Declaration) != Scope(n)) continue;
            int lookup = InitialOrSoleAssignment(receiver);
            while (Kind(lookup) == "await_expression") lookup = RuntimeOperand(Children(lookup).FirstOrDefault(-1));
            if (Kind(lookup) != "call_expression") continue;
            string observed = Member(Callee(lookup));
            string? target = RuntimeModuleTarget(Callee(lookup));
            if (target is not ("../models/user.UserModel.findByPk" or "../models/user.UserModel.findOne")) continue;
            string[] tags = ["stored-data", "user-content", "attacker-controlled", "model-lookup"];
            if (binding.Value < 0) tags = [.. tags, ModelAssignmentTag];
            Procedural(n, "stored-user-content", "source", "stored_user_content", new() { ["field"] = Field(n, "property") },
                ["CWE-20"], tags, "medium", "ast-grep 0.45.1 + stored-model-source",
                new(target, observed, Resolve(observed, lookup).Method!, "high"));
        }
        var reads = calls.Where(n => Resolve(Member(Callee(n)), n) is { Name: "fs.readFileSync", Method: "fully_qualified" } &&
            Enclosing(n) == "getSubsFromFile" && ValidSite(n));
        foreach (int read in reads)
        {
            int fn = Scope(read);
            string body = Compact(Text(fn)).Replace('"', '\'');
            if (Parameters(fn).Length != 0 || !body.Contains("('application.promotion.subtitles')??'owasp_promo.vtt'") ||
                !body.Contains("fs.readFileSync('frontend/dist/frontend/assets/public/videos/'+subtitles,'utf8')") || !body.Contains("returndata.toString()")) continue;
            foreach (int call in calls.Where(i => Scope(i) != fn && Kind(Callee(i)) == "identifier" && Lookup(Text(Callee(i)), i)?.Declaration == fn &&
                !Children(Field(i, "arguments")).Any() && ValidSite(i)))
            {
                Procedural(call, "stored-subtitle-content", "source", "stored_user_content", new() { ["field"] = call },
                    ["CWE-20"], ["stored-data", "subtitle", "local-file", "html-content"], "medium", "ast-grep 0.45.1 + local-subtitle-file-source");
                var site = (Label + "-stored-subtitle-content", call);
                var item = observations[site] with { RelatedEvidence = [EvidenceId.For(path, Label + "-filesystem-read", tree[read].Start, tree[read].End)] };
                observations[site] = item;
                int declaration = tree[call].Parent;
                if (Kind(declaration) != "variable_declarator") continue;
                string local = Text(Field(declaration, "name"));
                foreach (int replace in calls.Where(r => r > call && Scope(r) == Scope(call) && Text(Field(Callee(r), "property")) == "replace"))
                {
                    int assignment = tree[replace].Parent;
                    var args = Children(Field(replace, "arguments")).ToArray();
                    if (Kind(assignment) != "assignment_expression" || args.Length != 2 || !Text(args[0]).Contains("<script") || !Text(args[1]).Contains("text/vtt") ||
                        !Enumerable.Range(args[1], tree[args[1]].Next - args[1]).Any(i => Kind(i) == "identifier" && Lookup(Text(i), i)?.Declaration == declaration)) continue;
                    string html = Text(Field(assignment, "left"));
                    if (Member(Field(Callee(replace), "object")) != html) continue;
                    foreach (var (key, sink) in observations.Where(p => p.Value.Capability == "html_output" && p.Key.Node > replace && Scope(p.Key.Node) == Scope(call) &&
                        p.Value.Captures?.GetValueOrDefault("content")?.Text == html))
                        Paths.Add(MakePath(item, sink, [new("assignment", Location(declaration), null, local),
                            new("alias", Location(assignment), null, html + " via subtitle script replacement")], null, ["CWE-79"], false, "stored_file_to_html_flow_is_syntactic"));
                }
            }
        }
    }
}
