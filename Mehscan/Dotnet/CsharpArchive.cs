using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string ZipEntry = "System.IO.Compression.ZipArchiveEntry", ZipArchive = "System.IO.Compression.ZipArchive";
    private const string ZipName = "csharp-zip-entry-full-name", ZipExtract = "csharp-zip-entry-extract-to-file",
        ZipBoundary = "csharp-zip-entry-rooted-containment", CanonicalPath = "csharp-path-canonicalization", PathCheck = "csharp-path-containment-check";
    private const string ArchiveEngine = "mehscan bounded-csharp-archive 1";
    public static readonly string[] ArchiveRuleIds = [ZipName, ZipExtract, ZipBoundary, CanonicalPath, PathCheck];
    private static readonly Lazy<List<RulePattern>> PathPatterns = new(() => RuleCatalog.Compile([Language.Csharp],
        name => name.Replace('\\', '/') is "rules/cwe-22/path-canonicalization.yml" or "rules/cwe-22/path-containment.yml",
        id => id is CanonicalPath or PathCheck)[Language.Csharp]);
    private readonly List<(int Site, DotnetEvidence Item)> pathChecks = [];

    public void CollectArchive()
    {
        if (tree.Source.IndexOf("GetFullPath"u8) >= 0)
        {
            foreach (var hit in Scanner.Matches(tree, source, PathPatterns.Value, true, null))
            {
                var rule = hit.Rule.Definition;
                string role = rule.Id == CanonicalPath ? "value" : "path";
                if (hit.Matcher.CaptureFirstNode(hit.Rule.Captures[role]) is not int value) continue;
                var item = AddObservation(hit.Node, value, rule.Id, rule.Kind, rule.Capability, role, rule.Cwe, rule.Tags,
                    "ast-grep 0.45.1", rule.Confidence, version: rule.Version);
                if (hit.Rule.Captures.TryGetValue("base", out var variable) && hit.Matcher.CaptureFirstNode(variable) is int root)
                    AddArchiveCapture(item, "base", root);
                if (rule.Id == PathCheck && Usable(item)) pathChecks.Add((hit.Node, item));
            }
        }
        if (tree.Source.IndexOf("FullName"u8) >= 0)
            for (int n = 0; n < tree.Count; n++)
                if (Kind(n) == "member_access_expression" && Name(n) == "FullName" && ArchiveReceiver(n, tree.Field(n, "expression"), ZipEntry))
                    AddObservation(n, n, ZipName, "source", "archive_entry_path", "path", ["CWE-22"],
                        ["archive", "zip", "entry-path", "attacker-controlled"], ArchiveEngine);
        if (tree.Source.IndexOf("ExtractToFile"u8) < 0 && tree.Source.IndexOf("StartsWith"u8) < 0) return;
        foreach (int call in invocations)
        {
            int fn = tree.Field(call, "function");
            if (Kind(fn) != "member_access_expression") continue;
            string method = Name(fn);
            if (method is not ("ExtractToFile" or "StartsWith")) continue;
            int receiver = tree.Field(fn, "expression");
            var args = ArgumentValues(call).ToArray();
            if (method == "ExtractToFile" && args.Length > 0 && ArchiveReceiver(call, receiver, ZipEntry))
            {
                var sink = AddObservation(call, args[0], ZipExtract, "sink", "filesystem_write", "path", ["CWE-22"],
                    ["filesystem", "archive", "zip-extraction", "destination-path"], ArchiveEngine, "medium");
                AddArchiveCapture(sink, "entry", receiver);
            }
            if (method == "StartsWith" && args.Length >= 2 && Compact(Text(args[1])) == "StringComparison.Ordinal" && IsRootedBoundary(call, receiver, args[0]))
            {
                var item = AddObservation(call, receiver, ZipBoundary, "validation", "path_containment_check", "path", ["CWE-22"],
                    ["archive", "zip", "canonicalized", "component-boundary", "ordinal"], ArchiveEngine, "medium");
                AddArchiveCapture(item, "base", args[0]);
                if (Usable(item)) pathChecks.Add((call, item));
            }
        }
    }

    private void AddArchiveCapture(DotnetEvidence item, string role, int node)
    {
        item.Captures!.Add(role, Capture(node));
        item.Context.Literals!.Add(role, Literal(node));
    }

    private bool ArchiveReceiver(int site, int receiver, string canonical)
    {
        string name = Compact(Text(receiver));
        if (!Identifier(name)) return false;
        if (ReceiverIs(site, receiver, canonical, inferConstruction: false)) return true;
        int scope = FlowScope(site);
        foreach (int loop in tree.Ancestors(site).TakeWhile(n => n != scope))
        {
            if (Kind(loop) != "foreach_statement" || Text(tree.Field(loop, "left")) != name) continue;
            string type = Text(tree.Field(loop, "type"));
            if (TypeIs(type, canonical)) return true;
            int collection = tree.Field(loop, "right");
            if (type == "var" && canonical == ZipEntry && Kind(collection) == "member_access_expression" && Name(collection) == "Entries" &&
                ArchiveReceiver(loop, tree.Field(collection, "expression"), ZipArchive)) return true;
        }
        if (canonical != ZipArchive) return false;
        foreach (int decl in ReceiverDeclarations(name))
        {
            if (decl >= site) break;
            if (decl < scope || Kind(decl) != "variable_declarator" || Text(tree.Field(tree[decl].Parent, "type")) != "var" || !DatabaseLocalVisible(decl, site)) continue;
            foreach (int value in Named(decl))
            {
                if (Kind(value) == "object_creation_expression" && TypeIs(Text(tree.Field(value, "type")), ZipArchive)) return true;
                if (Kind(value) != "invocation_expression") continue;
                int fn = tree.Field(value, "function");
                if (Name(fn) == "OpenRead" && TypeIs(Text(tree.Field(fn, "expression")), "System.IO.Compression.ZipFile")) return true;
            }
        }
        return false;
    }

    private bool IsRootedBoundary(int site, int receiver, int root)
    {
        string destination = PriorDeclaration(Compact(Text(receiver)));
        string boundary = Compact(Text(root));
        return destination.Contains("=Path.GetFullPath(Path.Combine(") && destination.Contains($"Path.Combine({boundary},") &&
            destination.Contains(".FullName") && destination.EndsWith(')') && (Separated(boundary) || Separated(PriorDeclaration(boundary)));

        string PriorDeclaration(string name)
        {
            if (!Identifier(name)) return "";
            int scope = FlowScope(site);
            int decl = ReceiverDeclarations(name).LastOrDefault(n => n >= scope && n < site && Kind(n) == "variable_declarator", -1);
            return Compact(Text(decl));
        }
        static bool Separated(string text) => text.Contains("Path.GetFullPath(") &&
            (text.Contains("Path.DirectorySeparatorChar") || text.Contains("Path.AltDirectorySeparatorChar"));
    }

    private DotnetEvidence[]? PathProtections(int target, DotnetEvidence sink)
    {
        if (pathChecks.Count == 0 || sink.Capability is not ("filesystem_read" or "filesystem_write") ||
            sink.Captures?.GetValueOrDefault("path") is not {} path || path.Location.Start.ByteOffset != tree[target].Start) return null;
        var matches = pathChecks.Where(check => (sink.EnclosingSymbol == null || check.Item.EnclosingSymbol == null ||
            sink.EnclosingSymbol == check.Item.EnclosingSymbol) && Compact(check.Item.Captures!["path"].Text) == Compact(path.Text) &&
            GuardsPath(check.Site, target)).OrderBy(check => tree[check.Site].Start).ThenBy(check => check.Item.RuleId, StringComparer.Ordinal)
            .Select(check => check.Item).ToArray();
        return matches.Length == 0 ? null : matches;
    }

    private bool GuardsPath(int check, int target)
    {
        int guard = tree.Ancestors(check).FirstOrDefault(n => Kind(n) == "if_statement" && ContainsNode(tree.Field(n, "condition"), check), -1);
        if (guard < 0) return false;
        int branch = tree.Field(guard, "consequence");
        if (!Compact(Text(tree.Field(guard, "condition"))).TrimStart('(').StartsWith('!')) return ContainsNode(branch, target);
        int block = tree[guard].Parent;
        if (tree[guard].End >= tree[target].Start || Kind(block) != "block" || !ContainsNode(block, target) || !Exits(branch)) return false;
        string name = Compact(Text(target));
        for (int n = tree[guard].Next; n < target; n++)
            if (Kind(n) == "assignment_expression" && tree[n].End <= tree[target].Start && Compact(Text(tree.Field(n, "left"))) == name) return false;
        return true;

        bool Exits(int n) => Kind(n) switch {
            "return_statement" or "throw_statement" => true,
            "block" => Exits(Named(n).LastOrDefault(-1)),
            "if_statement" => Exits(tree.Field(n, "consequence")) && Exits(tree.Field(n, "alternative")),
            _ => false
        };
    }
    private bool ContainsNode(int parent, int child) => parent >= 0 && child >= parent && child < tree[parent].Next;
}
