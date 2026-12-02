using AstGrep;

namespace Mehscan;

internal sealed partial class CsharpDocument
{
    private const string ZipEntry = "System.IO.Compression.ZipArchiveEntry", ZipArchive = "System.IO.Compression.ZipArchive";
    private const string ZipName = "csharp-zip-entry-full-name", ZipExtract = "csharp-zip-entry-extract-to-file",
        ZipBoundary = "csharp-zip-entry-rooted-containment", CanonicalPath = "csharp-path-canonicalization", PathCheck = "csharp-path-containment-check";
    private const string ArchiveEngine = "mehscan bounded-csharp-archive 1";
    public static readonly string[] ArchiveRuleIds = [ZipName, ZipExtract, ZipBoundary, CanonicalPath, PathCheck];
    private static readonly Lazy<PatternSet<RulePattern>> PathPatterns = new(() => RuleCatalog.CompileCsharp(CsharpPatternPass.Archive));
    private readonly List<(int Site, DotnetEvidence Item)> pathChecks = [];

    public void CollectArchive()
    {
        if (tree.Source.IndexOf("GetFullPath"u8) >= 0)
        {
            foreach (var hit in Scanner.Matches(tree, source, PathPatterns.Value, true, null))
            {
                var item = AddCatalogObservation(hit);
                if (item.RuleId == PathCheck && Usable(item)) pathChecks.Add((hit.Node, item));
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
                AddLiteralCapture(sink, "entry", receiver);
            }
            if (method == "StartsWith" && args.Length >= 2 && Compact(Text(args[1])) == "StringComparison.Ordinal" && IsRootedBoundary(call, receiver, args[0]))
            {
                var item = AddObservation(call, receiver, ZipBoundary, "validation", "path_containment_check", "path", ["CWE-22"],
                    ["archive", "zip", "canonicalized", "component-boundary", "ordinal"], ArchiveEngine, "medium");
                AddLiteralCapture(item, "base", args[0]);
                if (Usable(item)) pathChecks.Add((call, item));
            }
        }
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

    private DotnetEvidence[]? PathProtections(int target, DotnetEvidence sink, string role = "path", RuleCatalog.ProtectionBinding? binding = null)
    {
        if (sink.RuleId == ScriptCall && scriptRestrictions?.GetValueOrDefault(sink.Location.Start.ByteOffset) is {} restriction) return [restriction];
        if (pathChecks.Count == 0 || sink.Capability is not ("filesystem_read" or "filesystem_write") ||
            sink.Captures?.GetValueOrDefault(role) is not {} path || path.Location.Start.ByteOffset != tree[target].Start) return null;
        var matches = pathChecks.Where(check =>
            (binding == null || check.Item.RuleId == ZipBoundary && check.Item.Capability == binding.Capability &&
                binding.ValueRoles.All(check.Item.Captures!.ContainsKey)) &&
            (sink.EnclosingSymbol == null || check.Item.EnclosingSymbol == null || sink.EnclosingSymbol == check.Item.EnclosingSymbol) &&
            check.Item.Captures!.TryGetValue(role, out var checkedPath) && Compact(checkedPath.Text) == Compact(path.Text) &&
            GuardCovers(check.Site, target, requireGuardProof: binding != null))
            .OrderBy(check => tree[check.Site].Start).ThenBy(check => check.Item.RuleId, StringComparer.Ordinal)
            .Select(check => check.Item).ToArray();
        return matches.Length == 0 ? null : matches;
    }

    private bool GuardCovers(int check, int target, bool redirect = false, bool requireGuardProof = false)
    {
        int guard = tree.Ancestors(check).FirstOrDefault(n => Kind(n) == "if_statement" && ContainsNode(tree.Field(n, "condition"), check), -1);
        if (guard < 0) return false;
        int branch = tree.Field(guard, "consequence");
        bool inBranch = ContainsNode(branch, target);
        if (redirect && inBranch) return true;
        int condition = tree.Field(guard, "condition");
        bool negative = requireGuardProof ? !inBranch : Compact(Text(condition)).TrimStart('(').StartsWith('!');
        if (requireGuardProof && !RequiresCheck(condition, inBranch)) return false;
        if (negative)
        {
            int block = tree[guard].Parent;
            if (tree[guard].End >= tree[target].Start || Kind(block) != "block" || !ContainsNode(block, target) || !Exits(branch)) return false;
        }
        else
        {
            if (!inBranch) return false;
            if (!requireGuardProof) return true;
        }
        string name = Compact(Text(target));
        for (int n = tree[requireGuardProof ? check : guard].Next; n < target; n++)
            if (Kind(n) == "assignment_expression" && tree[n].End <= tree[target].Start && Compact(Text(tree.Field(n, "left"))) == name) return false;
        return true;

        bool RequiresCheck(int n, bool whenTrue)
        {
            while (n >= 0 && Kind(n) == "parenthesized_expression") n = Named(n).FirstOrDefault(-1);
            if (n == check) return whenTrue;
            if (Kind(n) == "prefix_unary_expression" && Text(n).TrimStart().StartsWith('!'))
                return RequiresCheck(Named(n).FirstOrDefault(-1), !whenTrue);
            // A true conjunction or a false disjunction fixes the truth value of both operands.
            return Kind(n) == "binary_expression" && Text(tree.Field(n, "operator")) == (whenTrue ? "&&" : "||") &&
                (RequiresCheck(tree.Field(n, "left"), whenTrue) || RequiresCheck(tree.Field(n, "right"), whenTrue));
        }

        bool Exits(int n) => Kind(n) switch {
            "return_statement" or "throw_statement" => true,
            "block" => Exits(Named(n).LastOrDefault(-1)),
            "if_statement" => Exits(tree.Field(n, "consequence")) && Exits(tree.Field(n, "alternative")),
            _ => false
        };
    }
    private bool ContainsNode(int parent, int child) => parent >= 0 && child >= parent && child < tree[parent].Next;
}
