namespace Mehscan;

internal sealed partial class JavaScriptDocument
{
    // Recognize the reference scanner's two literal wrappers, without evaluating the program.
    private void CollectVmLoaders()
    {
        foreach (var (key, outer) in observations.Where(p => p.Value.SymbolResolution?.Canonical is "vm.runInContext" or "vm.runInNewContext").ToArray())
        {
            if (!operandsBySite[key].TryGetValue("code", out int code) || Kind(code) != "string") continue;
            string program = Text(code);
            if (program.Length < 2 || program.Contains('\\')) continue;
            string call = Compact(program[1..^1]);
            if (call.StartsWith("JSON.stringify(", StringComparison.Ordinal) && call.EndsWith(')')) call = call[15..^1];
            int sep = call.IndexOf(".load(", StringComparison.Ordinal);
            if (sep <= 0 || !call.EndsWith(')')) continue;
            string loader = call[..sep], payload = call[(sep + 6)..^1];
            static bool Identifier(string s) => s.Length > 0 && (s[0] == '_' || char.IsLetter(s[0])) && s.All(c => c == '_' || char.IsLetterOrDigit(c));
            if (!Identifier(loader) || !Identifier(payload)) continue;
            var binding = Resolve(loader + ".load", key.Node);
            if (binding.Name != "js-yaml.load") continue;
            string rule = Label + "-yaml-deserialization";
            var id = EvidenceId.For(path, rule, tree[key.Node].Start, tree[key.Node].End);
            var location = Location(code);
            observations[(rule, key.Node)] = new(id, rule, "sink", "deserialization", outer.Location, outer.EnclosingSymbol,
                new() { ["loader"] = new(loader, location), ["payload"] = new(payload, location) }, ["CWE-502"],
                ["deserialization", "yaml", "constant-vm-wrapper", "loader-capability:structured-data", "deserialization-input:bytes-or-text"], "medium",
                new("ast", "ast-grep 0.45.1 + constant-vm-wrapper", 1), outer.Context with { Literals = null },
                new(binding.Name, loader + ".load", binding.Method!, "high"), [outer.Id]);
            operandsBySite[(rule, key.Node)] = new() { ["payload"] = code };
        }
    }

    private void CollectVmPaths()
    {
        foreach (var (site, outer) in observations.Where(p => p.Value.SymbolResolution?.Canonical is "vm.runInContext" or "vm.runInNewContext"))
        {
            var args = Children(Field(site.Node, "arguments")).ToArray();
            if (args.Length < 2 || Kind(args[0]) != "string" || Kind(args[1]) != "identifier" || ValueBinding(args[1]) is not {} sandbox) continue;
            var fields = SelectorProperties(sandbox.Value);
            if (fields == null) continue;
            string code = Compact(Text(args[0])[1..^1]);
            if (code.StartsWith("JSON.stringify(", StringComparison.Ordinal) && code.EndsWith(')')) code = code[15..^1];
            int paren = code.IndexOf('(');
            if (paren <= 0 || !code.EndsWith(')')) continue;
            string api = code[..paren], argument = code[(paren + 1)..^1], sandboxName = Text(args[1]);
            var names = api.Split('.');
            if (!fields.TryGetValue(argument, out int value) || !fields.TryGetValue(names[0], out int apiValue) ||
                ValueBinding(value) is not {} data || Scope(data.Declaration) != Scope(site.Node)) continue;
            string? target = Resolve(Text(apiValue) + (names.Length == 2 ? "." + names[1] : ""), site.Node).Name;
            var sink = outer;
            if (target == "js-yaml.load")
            {
                if (!observations.TryGetValue((Label + "-yaml-deserialization", site.Node), out sink!)) continue;
            }
            else if (target != "notevil.eval") continue;
            if (Enumerable.Range(sandbox.Declaration + 1, site.Node - sandbox.Declaration - 1).Any(i => Kind(i) == "assignment_expression" &&
                Member(Field(i, "left")).StartsWith(sandboxName + ".", StringComparison.Ordinal))) continue;
            int payload = data.Value;
            if (Kind(payload) == "binary_expression" && Text(Field(payload, "operator")) is "||" or "??" && Literal(Field(payload, "right")).Value is StringLiteral)
                payload = Field(payload, "left");
            if (Kind(payload) == "call_expression" && target == "js-yaml.load" && Text(Field(Callee(payload), "property")) == "toString") payload = Callee(payload);
            if (Kind(payload) != "member_expression") continue;
            var inputs = observations.Where(p => p.Value.Kind == "source" && Contains(payload, p.Key.Node) &&
                (target == "js-yaml.load" ? p.Value.Capability == "uploaded_file_content" : p.Value.Capability == "http_request_data"))
                .OrderBy(p => tree[p.Key.Node].End - tree[p.Key.Node].Start).ToArray();
            if (inputs.Length == 0) continue;
            var input = inputs[0].Value;
            bool guarded = tree.Ancestors(site.Node).TakeWhile(i => !Function(Kind(i))).Any(i => Kind(i) is "if_statement" or "try_statement" or "switch_statement");
            string[] cwe = target == "js-yaml.load" ? ["CWE-502"] : ["CWE-94"];
            var result = MakePath(input, sink, [new("assignment", Location(data.Declaration), null, Text(value)),
                new("alias", Location(sandbox.Declaration), null, sandboxName + "." + argument), new("alias", Location(args[0]), null, code)],
                null, cwe, guarded);
            if (guarded) result = result with { UncertaintyReasons = [.. (result.UncertaintyReasons ?? []).Where(r => !r.StartsWith("node_guarded_", StringComparison.Ordinal)), "embedded_program_resolution_is_syntactic"] };
            Paths.Add(result);
        }
    }
}
