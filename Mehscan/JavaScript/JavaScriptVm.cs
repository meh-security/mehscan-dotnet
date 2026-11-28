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
}
