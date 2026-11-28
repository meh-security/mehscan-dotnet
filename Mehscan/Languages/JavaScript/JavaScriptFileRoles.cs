namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    private const string FileRoleEngine = "ast-grep 0.45.1 + bounded-node-file-roles";
    private const string PugEngine = "ast-grep 0.45.1 + express-pug-layout-options";

    private IEnumerable<int> Subtree(int n) => n < 0 ? [] : Enumerable.Range(n, tree[n].Next - n);
    private void LinkContext(int n, string sinkRule, JavaScriptEvidence input, List<PathStep> steps, string[] cwe, string reason, bool conditional = false)
    {
        var key = (Label + "-" + sinkRule, n);
        var sink = observations[key] with { RelatedEvidence = [input.Id] };
        observations[key] = sink;
        if (input.Context.Reachability.State != "reachable" || sink.Context.Reachability.State != "reachable") return;
        var result = MakePath(input, sink, steps, null, cwe, false, reason);
        if (conditional) result = result with { UncertaintyReasons = [.. (result.UncertaintyReasons ?? []).Where(s => s != reason), "control_flow_context_not_modeled", reason] };
        Paths.Add(result);
    }

    private void CollectFileRoles()
    {
        foreach (int n in calls)
        {
            if (!ValidSite(n)) continue;
            string observed = Member(Callee(n));
            var args = Children(Field(n, "arguments")).ToArray();
            if (observed == "res.render" && args.Length >= 2 && Literal(args[0]).Value is StringLiteral && Kind(args[1]) == "object" &&
                RequestBody(args[1]) is int body && body >= 0 && Text(body) == "req.body")
            {
                var candidate = observations.Where(p => p.Value.Kind == "source" && p.Value.Capability == "http_request_data" && p.Key.Node < n &&
                    Scope(p.Key.Node) == Scope(n) && p.Value.Captures?.GetValueOrDefault("name")?.Text == "layout").OrderByDescending(p => p.Key.Node).FirstOrDefault();
                if (candidate.Value == null) continue;
                const string rule = "express-pug-layout-filesystem-read";
                Procedural(n, rule, "sink", "filesystem_read", new() { ["path"] = body, ["template"] = args[0] }, ["CWE-22"],
                    ["filesystem", "template", "express", "pug", "layout-options"], "medium", PugEngine, literalRole: "template");
                var key = (Label + "-" + rule, n);
                var item = observations[key] with { RelatedEvidence = [candidate.Value.Id] };
                observations[key] = item;
                if (tree.Ancestors(candidate.Key.Node).Any(i => Kind(i) == "if_statement" && Contains(i, n) &&
                    Contains(Field(i, "consequence"), n) != Contains(Field(i, "consequence"), candidate.Key.Node))) continue;
                Paths.Add(MakePath(candidate.Value, item, [new("alias", Location(body), null, "req.body spread into render layout options")], null, ["CWE-22"], false, "control_flow_context_not_modeled"));
            }
            if (args.Length != 1) continue;
            if (observed == "fs.createWriteStream") Archive(n, args[0]);
            if (observed.EndsWith(".sendFile", StringComparison.Ordinal)) SendFile(n, args[0]);
        }

        void Archive(int n, int raw)
        {
            int loop = tree.Ancestors(n).FirstOrDefault(i => Kind(i) == "for_in_statement" && Member(Field(i, "right")) == "directory.files", -1);
            int guard = tree.Ancestors(n).FirstOrDefault(i => Kind(i) == "if_statement" && Contains(Field(i, "consequence"), n), -1);
            if (loop < 0 || guard < 0) return;
            int cond = Field(guard, "condition");
            int check = Subtree(cond).FirstOrDefault(i => Kind(i) == "call_expression" && Text(Field(Callee(i), "property")) == "includes" &&
                Compact(Text(Field(i, "arguments"))).Replace('"', '\'') == "(path.resolve('.'))", -1);
            if (check < 0 || ValueBinding(Field(Callee(check), "object")) is not {} resolved || Member(Callee(resolved.Value)) != "path.resolve") return;
            foreach (int identifier in Subtree(raw).Where(i => Kind(i) == "identifier"))
            {
                if (ValueBinding(identifier) is not {} file || Member(file.Value) != "entry.path" || !Contains(loop, file.Declaration) ||
                    !Subtree(resolved.Value).Any(i => Kind(i) == "identifier" && ValueBinding(i)?.Declaration == file.Declaration)) continue;
                int input = file.Value;
                Procedural(input, "archive-entry-path", "source", "uploaded_file_path", new() { ["path"] = input }, ["CWE-22", "CWE-434"],
                    ["archive", "zip-entry", "attacker-controlled", "maximum-depth-1"], "medium", FileRoleEngine);
                const string rule = "archive-raw-path-write";
                Procedural(n, rule, "sink", "filesystem_write", new() { ["path"] = raw, ["write_path"] = raw, ["entry_assignment"] = file.Declaration,
                    ["resolved_target"] = resolved.Value, ["containment_check"] = cond }, ["CWE-22", "CWE-434"], ["archive", "zip-slip", "substring-containment", "raw-entry-write"], "medium", FileRoleEngine);
                LinkContext(n, rule, observations[(Label + "-archive-entry-path", input)], [
                    new("assignment", Location(file.Declaration), null, "archive entry path assigned to local filename"),
                    new("alias", Location(resolved.Value), null, "canonical target computed but not used for the write"),
                    new("ineffective_protection", Location(cond), null, "substring containment check does not establish path containment"),
                    new("alias", Location(raw), null, "raw archive entry path selected as filesystem write target")], ["CWE-434", "CWE-22"], "node_file_role_relationship_is_syntactic");
                break;
            }
        }

        void SendFile(int n, int served)
        {
            int fn = Scope(n);
            if (FunctionName(fn) != "verify" || Member(Callee(served)) != "path.resolve" || !Children(Field(served, "arguments")).Any(a => Text(a) == "file")) return;
            int param = Parameters(fn).FirstOrDefault(i => Text(i) == "file", -1);
            if (param < 0 || !calls.Any(c => Member(Callee(c)) == "verify" && Children(Field(c, "arguments")).FirstOrDefault(-1) is int a &&
                ValueBinding(a) is {} b && Member(b.Value) == "params.file")) return;
            int transform = BodyNodes(fn).FirstOrDefault(i => i < n && Kind(i) == "assignment_expression" && Compact(Text(i)) == "file=security.cutOffPoisonNullByte(file)", -1);
            if (transform < 0) return;
            int branch = tree.Ancestors(transform).FirstOrDefault(i => Kind(i) == "if_statement" && Contains(Field(i, "consequence"), transform) &&
                Compact(Text(Field(i, "condition"))).Contains("endsWithAllowlistedFileType(file)"), -1);
            if (branch < 0) return;
            int condition = Field(branch, "condition");
            Procedural(param, "forwarded-file-parameter", "source", "http_request_data", new() { ["name"] = param }, ["CWE-20"],
                ["http", "express", "forwarded-parameter", "maximum-depth-1"], "medium", FileRoleEngine);
            const string rule = "poison-null-byte-send-file";
            Procedural(n, rule, "sink", "filesystem_read", new() { ["path"] = served, ["served_path"] = served, ["null_byte_transform"] = transform, ["suffix_check"] = condition },
                ["CWE-22"], ["express", "send-file", "poison-null-byte", "check-before-transform"], "medium", FileRoleEngine);
            LinkContext(n, rule, observations[(Label + "-forwarded-file-parameter", param)], [
                new("ineffective_protection", Location(condition), null, "file suffix checked before subsequent path transformation"),
                new("alias", Location(transform), null, "poison null byte removed after allowlist decision"),
                new("alias", Location(served), null, "post-transformation filename selected for sendFile")], ["CWE-22"], "node_file_role_relationship_is_syntactic");
        }
    }
}
