using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string ScriptCall = "csharp-dynamic-code", ScriptRestriction = "csharp-dynamic-code-restriction",
        HashChoice = "csharp-hash-algorithm-selection";
    public static readonly string[] CatalogOperationIds = [ScriptCall, ScriptRestriction, HashChoice, "csharp-file-upload-source",
        "csharp-uploaded-file-content", "csharp-uploaded-file-path", "csharp-uploaded-filename-validation"];

    private static readonly Lazy<PatternSet<RulePattern>> OperationPatterns = new(() => RuleCatalog.Compile([Language.Csharp],
        name => name.Replace('\\', '/') is "rules/cwe-94/dynamic-code.yml" or "rules/cwe-94/dynamic-code-restriction.yml" or
            "rules/cwe-327/hash-algorithm.yml" or "rules/cwe-434/file-upload.yml" or "rules/cwe-434/uploaded-file-path.yml" or
            "rules/cwe-434/uploaded-file-content.yml" or "rules/cwe-434/uploaded-filename-validation.yml",
        id => CatalogOperationIds.Contains(id), includeSymbols: true)[Language.Csharp]);

    private Dictionary<int, DotnetEvidence>? scriptRestrictions;
    private HashSet<(int Scope, string Name)>? hashReceiverShadows;

    public void CollectCatalogOperations(ImportScope project)
    {
        var bytes = tree.Source;
        bool scripting = bytes.IndexOf("EvaluateAsync"u8) >= 0 || bytes.IndexOf("RunAsync"u8) >= 0 || bytes.IndexOf("Parse"u8) >= 0;
        bool uploads = bytes.IndexOf("Files"u8) >= 0 || bytes.IndexOf("GetFileName"u8) >= 0;
        bool hashing = bytes.IndexOf("Cryptography"u8) >= 0 || project.ImportsCryptography;
        if (!scripting && !uploads && !hashing) return;
        bool Include(RulePattern p) => p.Definition.Id switch { ScriptCall or ScriptRestriction => scripting,
            HashChoice => hashing, _ => uploads };
        Dictionary<(int Node, string Rule), Dictionary<string, int>> matched = [];
        foreach (var hit in Scanner.Matches(tree, source, OperationPatterns.Value, true, null, Include))
        {
            Dictionary<string, int> captures = new(StringComparer.Ordinal);
            foreach (var (role, variable) in hit.Rule.Captures)
                if (hit.Matcher.CaptureFirstNode(variable) is int operand) captures.Add(role, operand);
            matched.Add((hit.Node, hit.Rule.Definition.Id), captures);
            if (hit.Rule.Definition.Id is not (ScriptCall or HashChoice))
                Emit(hit.Node, hit.Rule.Definition, captures, true, null);
        }
        foreach (var rule in OperationPatterns.Value.Items.Where(Include).Select(p => p.Definition).DistinctBy(r => r.Id).Where(r => r.Symbols.Length != 0))
        {
            foreach (int site in rule.Id == HashChoice ? invocations.Concat(creations) : invocations)
            {
                bool constructor = Kind(site) == "object_creation_expression";
                string observed = Text(tree.Field(site, constructor ? "type" : "function")).Trim();
                string name = Terminal(observed);
                matched.TryGetValue((site, rule.Id), out var caps);
                if (!constructor && caps == null && !rule.Symbols.Any(s => s.Canonical.EndsWith("." + name, StringComparison.Ordinal))) continue;
                apiBindings ??= IndexApiBindings(project);
                string head = observed.Split(['.', ':'], 2)[0];
                if (!constructor && !observed.StartsWith("global::", StringComparison.Ordinal))
                {
                    bool shadowedParameter = (rule.Id == HashChoice || apiBindings.Imports.HasAlias(head)) &&
                        ReceiverDeclarations(head).Any(p => Kind(p) == "parameter" && tree.Ancestors(p).Any(a =>
                            (Callable(Kind(a)) || Kind(a) == "anonymous_method_expression") && ContainsNode(a, site)));
                    if (shadowedParameter || rule.Id == HashChoice && HashReceiverShadowed(head, site)) continue;
                }
                ResolvedSymbol? symbol = null;
                RuleSymbol? signature = null;
                foreach (var candidate in rule.Symbols)
                {
                    symbol = apiBindings.Imports.Resolve(observed, candidate.Canonical, apiBindings.Types.Contains(head));
                    if (symbol != null) { signature = candidate; break; }
                }
                if (symbol == null && (rule.Id == HashChoice || caps == null || apiBindings.Types.Contains(head))) continue;
                bool structural = caps != null;
                if (caps == null)
                {
                    var args = Named(tree.Field(site, "arguments")).ToArray();
                    caps = signature!.Captures.Where(p => p.Value < args.Length).ToDictionary(p => p.Key, p => args[p.Value]);
                }
                Emit(site, rule, caps, structural, symbol);
            }
        }

        void Emit(int site, RuleDefinition rule, Dictionary<string, int> captures, bool structural, ResolvedSymbol? symbol)
        {
            var tags = rule.Tags;
            if (rule.Id == ScriptCall && captures.TryGetValue("code", out int code))
            {
                string text = Text(code).Trim();
                var literal = Literal(code);
                if (DynamicOperand(text, literal)) tags = [.. tags, "review-origin:decision-critical"];
                else if (ReviewLanguageOperand(text, literal)) tags = [.. tags, "review-origin:decision-critical", "review-language:csharp"];
            }
            var location = source.Locate(tree[site].Start, tree[site].End);
            int owner = EnclosingMethod(site);
            var item = new DotnetEvidence(EvidenceId.For(file.Relative, rule.Id, tree[site].Start, tree[site].End), rule.Id, rule.Kind, rule.Capability,
                location, owner < 0 ? null : Name(owner), captures.Count == 0 ? null : captures.ToDictionary(p => p.Key, p => Capture(p.Value)),
                rule.Cwe, tags, rule.Confidence, new("ast", structural ? "ast-grep 0.45.1" : "ast-grep 0.45.1 + symbol-normalizer", rule.Version),
                new(false, Reach(site), (regions ??= new(source.Bytes)).At(tree[site].Start, tree[site].End),
                    captures.Count == 0 ? null : captures.ToDictionary(p => p.Key, p => Literal(p.Value))), SymbolResolution: symbol);
            Evidence.Add(item);
            if (!Usable(item)) return;
            if (rule.Kind == "source") requestValues.Add((site, item));
            else if (rule.Id == ScriptRestriction) (scriptRestrictions ??= []).Add(location.Start.ByteOffset, item);
            else if (rule.Id == ScriptCall && captures.TryGetValue("code", out int input)) LinkInputParameters(input, item);
        }
    }

    private bool HashReceiverShadowed(string head, int site)
    {
        if (hashReceiverShadows == null)
        {
            hashReceiverShadows = [];
            for (int n = 0; n < tree.Count; n++)
            {
                if (Kind(n) is not ("variable_declarator" or "property_declaration" or "method_declaration" or "local_function_statement" or
                    "declaration_pattern" or "foreach_statement")) continue;
                int name = tree.Field(n, "name");
                if (name < 0) name = tree.Field(n, "left");
                int scope = tree.Ancestors(n).FirstOrDefault(a => Kind(a) is "block" or "for_statement" or "foreach_statement" or "using_statement" or
                    "fixed_statement" or "switch_section" or "catch_clause" or "class_declaration" or "struct_declaration" or "record_declaration" or "interface_declaration", -1);
                if (name >= 0 && scope >= 0) hashReceiverShadows.Add((scope, Text(name).Trim()));
            }
        }
        return tree.Ancestors(site).Any(scope => hashReceiverShadows.Contains((scope, head)));
    }
}
