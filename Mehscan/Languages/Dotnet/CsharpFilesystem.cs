using AstGrep;
using System.Text;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string FileRead = "csharp-filesystem-read", FileWrite = "csharp-filesystem-write";
    private static readonly string[] WriteModes = ["Create", "CreateNew", "OpenOrCreate", "Append", "Truncate"];
    public static readonly string[] FilesystemRuleIds = [FileRead, FileWrite, "csharp-filestream-read", "csharp-filestream-write",
        "csharp-file-copy-source", "csharp-file-copy-destination", "csharp-file-move-source", "csharp-file-move-destination"];
    private static readonly Lazy<PatternSet<RulePattern>> FilePatterns = new(() => RuleCatalog.Compile([Language.Csharp],
        name => name.Replace('\\', '/') == "rules/cwe-22/filesystem-access.yml", id => id is FileRead or FileWrite, includeSymbols: true)[Language.Csharp]);
    private static readonly Lazy<ILookup<string, (RuleDefinition Rule, RuleSymbol Symbol)>> FileMethods = new(() =>
        FilePatterns.Value.Items.Select(p => p.Definition).DistinctBy(d => d.Id).SelectMany(d => d.Symbols.Select(s => (d, s)))
            .ToLookup(pair => Terminal(pair.s.Canonical), pair => (pair.d, pair.s), StringComparer.Ordinal));

    public sealed class ImportScope
    {
        private readonly Dictionary<string, string> aliases;
        private readonly HashSet<string> namespaces, statics;
        public ImportScope(IEnumerable<string> directives, ImportScope? project = null)
        {
            aliases = project == null ? new(StringComparer.Ordinal) : new(project.aliases, StringComparer.Ordinal);
            namespaces = project == null ? new(StringComparer.Ordinal) : new(project.namespaces, StringComparer.Ordinal);
            statics = project == null ? new(StringComparer.Ordinal) : new(project.statics, StringComparer.Ordinal);
            foreach (string directive in directives)
            {
                var raw = directive.Trim();
                string? target = raw.StartsWith("global using ", StringComparison.Ordinal) ? raw[13..] :
                    raw.StartsWith("using ", StringComparison.Ordinal) ? raw[6..] : null;
                if (target == null) continue;
                target = target.TrimEnd(';').Trim();
                if (target.StartsWith("static ", StringComparison.Ordinal)) statics.Add(target[7..].Trim());
                else if (target.IndexOf('=') is int at && at >= 0) aliases[target[..at].Trim()] = target[(at + 1)..].Trim();
                else namespaces.Add(target);
            }
        }
        public bool HasAlias(string name) => aliases.ContainsKey(name);
        public bool ImportsCryptography => namespaces.Concat(statics).Concat(aliases.Values).Any(t => t.Contains("Cryptography", StringComparison.Ordinal));
        public bool HasAliasForStream => aliases.Values.Any(t => t is "System.IO.FileStream" or "global::System.IO.FileStream");
        private static string Normalize(string text) => (text.StartsWith("global::", StringComparison.Ordinal) ? text[8..] : text).Replace("::", ".");
        public ResolvedSymbol? Resolve(string observed, string canonical, bool shadowed)
        {
            observed = Normalize(observed);
            if (observed == canonical) return new(canonical, observed, "fully_qualified", "exact");
            int dot = observed.IndexOf('.');
            string head = dot < 0 ? observed : observed[..dot];
            if (aliases.TryGetValue(head, out string? alias) && Normalize(alias + observed[head.Length..]) == canonical)
                return new(canonical, observed, "alias", "high");
            if (!canonical.EndsWith("." + observed, StringComparison.Ordinal)) return null;
            string prefix = canonical[..^(observed.Length + 1)];
            if (namespaces.Contains(prefix) || namespaces.Contains("global::" + prefix))
                return shadowed ? null : new(canonical, observed, "imported_namespace", "high");
            return statics.Contains(prefix) || statics.Contains("global::" + prefix) ? new(canonical, observed, "static_import", "high") : null;
        }
    }

    public static string[] ReadGlobalImports(byte[] utf8)
    {
        List<string> imports = [];
        foreach (var line in Encoding.UTF8.GetString(utf8).AsSpan().EnumerateLines())
            if (line.TrimStart().StartsWith("global using ", StringComparison.Ordinal)) imports.Add(line.ToString());
        return [.. imports];
    }

    private sealed record ApiBindings(ImportScope Imports, HashSet<string> Types,
        Dictionary<string, List<(int Node, int Scope, bool Hoisted)>> Declarations);

    private ApiBindings IndexApiBindings(ImportScope project)
    {
        var directives = new List<string>();
        var types = new HashSet<string>(StringComparer.Ordinal);
        var bindings = new Dictionary<string, List<(int Node, int Scope, bool Hoisted)>>(StringComparer.Ordinal);
        for (int n = 0; n < tree.Count; n++)
        {
            string kind = Kind(n);
            if (kind == "using_directive") { directives.Add(Text(n)); continue; }
            if (kind is "class_declaration" or "struct_declaration" or "interface_declaration" or "enum_declaration" or "record_declaration") types.Add(Name(n));
            bool hoisted = kind is "class_declaration" or "enum_declaration" or "struct_declaration";
            if (!hoisted && kind is not ("parameter" or "variable_declarator" or "assignment_expression" or "implicit_parameter")) continue;
            int part = kind == "implicit_parameter" ? n : tree.Field(n, kind == "assignment_expression" ? "left" : "name");
            if (part < 0) continue;
            int scope = tree.Ancestors(n).FirstOrDefault(i => Kind(i) is "method_declaration" or "lambda_expression" or
                "block" or "class_declaration" or "compilation_unit");
            for (int child = part; child < tree[part].Next; child++)
            {
                if (Kind(child) is not ("identifier" or "implicit_parameter")) continue;
                string name = Text(child);
                if (!bindings.TryGetValue(name, out var found)) bindings.Add(name, found = []);
                found.Add((n, scope, hoisted));
            }
        }
        return new(new(directives, project), types, bindings);
    }

    private ApiBindings? apiBindings;
    private ResolvedSymbol? OwnedSymbol(ImportScope project, int site, string observed, string canonical)
    {
        apiBindings ??= IndexApiBindings(project);
        string name = observed.StartsWith("global::", StringComparison.Ordinal) ? observed[8..] : observed;
        string head = name.Split('.', 2)[0];
        if (ShadowsApi(head, site)) return null;
        return apiBindings.Imports.Resolve(observed, canonical, apiBindings.Types.Contains(head));
    }

    private bool ShadowsApi(string head, int site) => apiBindings!.Declarations.TryGetValue(head, out var declarations) &&
        declarations.Any(d => (d.Hoisted || d.Node < site) && d.Scope <= site && site < tree[d.Scope].Next);

    private static bool MayCallFileApi(ReadOnlySpan<byte> text) =>
        text.IndexOf("File"u8) >= 0 || text.IndexOf("Read"u8) >= 0 || text.IndexOf("Write"u8) >= 0 ||
        text.IndexOf("Open"u8) >= 0 || text.IndexOf("Delete"u8) >= 0 || text.IndexOf("Move"u8) >= 0 ||
        text.IndexOf("Create"u8) >= 0 || text.IndexOf("Copy"u8) >= 0 || text.IndexOf("Append"u8) >= 0 ||
        text.IndexOf("GetDirectories"u8) >= 0;

    public void CollectFilesystem(ImportScope project)
    {
        if (!MayCallFileApi(tree.Source) && !project.HasAliasForStream) return;
        Dictionary<int, (RuleDefinition Rule, Dictionary<string, int> Captures)> raw = [];
        foreach (var hit in Scanner.Matches(tree, source, FilePatterns.Value, true, null))
        {
            var patternCaptures = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var (role, variable) in hit.Rule.Captures)
                if (hit.Matcher.CaptureFirstNode(variable) is int operand) patternCaptures.Add(role, operand);
            raw.Add(hit.Node, (hit.Rule.Definition, patternCaptures));
        }

        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            string method = Kind(fn) == "member_access_expression" ? Name(fn) : Text(fn);
            if (!FileMethods.Value.Contains(method) && method is not ("Open" or "Move")) continue;
            string observed = Text(fn).Trim(), callee = Compact(observed);
            int[] args = Named(tree.Field(call, "arguments")).ToArray();
            if (callee is "File.Copy" or "System.IO.File.Copy" or "File.Move" or "System.IO.File.Move")
            {
                int from = FormalArgument(args, "sourceFileName", 0), to = FormalArgument(args, "destFileName", 1);
                if (from >= 0 && to >= 0)
                {
                    string verb = method.ToLowerInvariant();
                    FileEvidence(call, $"csharp-file-{verb}-source", "filesystem_read", new() { ["path"] = from, ["operation"] = call },
                        ["filesystem", "path", verb, "source"], "mehscan csharp-mainstream-summary 1", 1, "medium");
                    FileEvidence(call, $"csharp-file-{verb}-destination", "filesystem_write", new() { ["path"] = to, ["operation"] = call },
                        ["filesystem", "path", verb, "destination"], "mehscan csharp-mainstream-summary 1", 1, "medium");
                }
            }
            if (method == "Open" && args.Length >= 2 && OwnedSymbol(project, call, observed, "System.IO.File.Open") != null)
            {
                AddOpen(call, observed, args);
                continue;
            }
            if (!observed.Contains('.') || method is "EnumerateFiles" or "GetDirectories" or "GetFiles" && args.Length < 3) continue;
            raw.TryGetValue(call, out var pattern);
            foreach (var (rule, signature) in FileMethods.Value[method])
            {
                var symbol = OwnedSymbol(project, call, observed, signature.Canonical);
                if (symbol == null) continue;
                bool matched = rule == pattern.Rule;
                Dictionary<string, int> captures = matched ? pattern.Captures : signature.Captures.Where(p => p.Value < args.Length)
                    .ToDictionary(p => p.Key, p => args[p.Value], StringComparer.Ordinal);
                if (callee is "File.Copy" or "System.IO.File.Copy")
                {
                    Bind("path", "sourceFileName", 0); Bind("destination", "destFileName", 1);
                }
                else if (callee is "Directory.Move" or "System.IO.Directory.Move")
                {
                    Bind("source", "sourceDirName", 0); Bind("filesystem_source", "sourceDirName", 0); Bind("path", "destDirName", 1);
                }
                else Bind("path", "path", 0);
                bool paired = callee is "File.Copy" or "System.IO.File.Copy" && FormalArgument(args, "sourceFileName", 0) >= 0 &&
                    FormalArgument(args, "destFileName", 1) >= 0;
                FileEvidence(call, rule.Id, rule.Capability, captures, rule.Tags, matched ? "ast-grep 0.45.1" : "ast-grep 0.45.1 + symbol-normalizer",
                    rule.Version, rule.Confidence, symbol, duplicateCopySource: paired);
                break;

                void Bind(string role, string formal, int index)
                {
                    int operand = FormalArgument(args, formal, index);
                    if (operand >= 0) captures[role] = operand;
                }
            }
        }
        // An alias to FileStream may have a completely different spelling.
        if (tree.Source.IndexOf("FileStream"u8) < 0 && !project.HasAliasForStream) return;
        foreach (int call in creations)
        {
            string type = Text(tree.Field(call, "type"));
            if (OwnedSymbol(project, call, type, "System.IO.FileStream") == null) continue;
            int[] args = Named(tree.Field(call, "arguments")).ToArray();
            if (args.Length >= 2) AddOpen(call, type, args);
        }

        void AddOpen(int site, string observed, int[] args)
        {
            int path = FormalArgument(args, "path", 0), mode = FormalArgument(args, "mode", 1), access = FormalArgument(args, "access", 2);
            if (path < 0) path = Kind(args[0]) == "argument" ? Named(args[0]).LastOrDefault(args[0]) : args[0];
            string modeText = Text(mode);
            string label;
            if (WriteModes.Any(m => OwnedSymbol(project, site, modeText, "System.IO.FileMode." + m) != null)) label = "write";
            else if (OwnedSymbol(project, site, modeText, "System.IO.FileMode.Open") == null) label = "unresolved";
            else if (access < 0 || OwnedSymbol(project, site, Text(access), "System.IO.FileAccess.ReadWrite") != null || OwnedSymbol(project, site, Text(access), "System.IO.FileAccess.Write") != null) label = "write";
            else label = OwnedSymbol(project, site, Text(access), "System.IO.FileAccess.Read") != null ? "read" : "unresolved";
            bool write = label == "write";
            string rule = observed.EndsWith("FileStream", StringComparison.Ordinal) ? "csharp-filestream-" + (write ? "write" : "read") : write ? FileWrite : FileRead;
            var captures = new Dictionary<string, int> { ["path"] = path };
            if (mode >= 0) captures.Add("mode", mode);
            var fact = new OperandFact("filesystem_mode", "local_operand_origin", source.Locate(tree[site].Start, tree[site].End),
                mode < 0 ? "default:" + label : label + ":" + modeText, label == "unresolved" ? ["effective_mode_and_successful_open"] : []);
            FileEvidence(site, rule, write ? "filesystem_write" : "filesystem_read", captures, ["filesystem", "path", "sdk-owned-open", "filesystem-mode:" + label],
                "mehscan filesystem-api-modes 1", 3, "high", facts: [fact]);
        }
    }

    private int FormalArgument(int[] args, string name, int index)
    {
        foreach (int arg in args)
            if (Name(arg) == name) return Named(arg).LastOrDefault(-1);
        return index < args.Length && tree.Field(args[index], "name") < 0 ? Named(args[index]).LastOrDefault(-1) : -1;
    }

    private void FileEvidence(int call, string rule, string capability, Dictionary<string, int> captures, string[] tags,
        string engine, int version, string confidence, ResolvedSymbol? symbol = null, OperandFact[]? facts = null, bool duplicateCopySource = false)
    {
        int owner = EnclosingMethod(call);
        var item = new DotnetEvidence(EvidenceId.For(file.Relative, rule, tree[call].Start, tree[call].End), rule, "sink", capability,
            source.Locate(tree[call].Start, tree[call].End), owner < 0 ? null : Name(owner),
            captures.Count == 0 ? null : captures.ToDictionary(p => p.Key, p => Capture(p.Value)), ["CWE-22"], tags, confidence, new("ast", engine, version),
            new(false, Reach(call), (regions ??= new(source.Bytes)).At(tree[call].Start, tree[call].End),
                captures.Count == 0 ? null : captures.ToDictionary(p => p.Key, p => Literal(p.Value)), facts), SymbolResolution: symbol);
        Evidence.Add(item);
        if (!Usable(item) || duplicateCopySource) return;
        if (captures.TryGetValue("path", out int target)) LinkInputParameters(target, item);
        if (captures.TryGetValue("filesystem_source", out int from)) LinkInputParameters(from, item);
    }
}
