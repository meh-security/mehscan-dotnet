using AstGrep;
using System.Globalization;
using System.Text;

namespace Mehscan;

internal sealed record CallArgument(int Index, string Text, Location Location);
internal sealed record CallExpression(string AstKind, string Text, Location Location);
internal sealed record CallAnchor(string Name, Location Location);
internal sealed record NativeCallSite(string Callee, string CallKind, string Text, List<CallArgument> Arguments,
    CallExpression? Expression, CallAnchor? Enclosing, string[] Ambiguity, Location Location);
internal sealed record NativeCallResults(Dictionary<string, string> Query, string[] Limitations, List<string>? SkippedFiles,
    List<string>? ParseRecoveredFiles, List<NativeCallSite> Matches);

internal static class NativeCallSites
{
    private static readonly string[] Limitations = [
        "syntax inventory only; no type, overload, alias, macro, call-graph, control-flow, or value-flow resolution",
        "matches do not establish security reachability, attacker influence, or a finding"
    ];

    private static bool Identifier(string value) => value.Length > 0 && value.EnumerateRunes().All(r =>
        r.Value == '_' || Rune.IsLetterOrDigit(r) || Rune.GetUnicodeCategory(r) is UnicodeCategory.LetterNumber or UnicodeCategory.OtherNumber);

    private static string? Terminal(string text)
    {
        foreach (string separator in new[] { "->", ".", "::" })
        {
            int at = text.LastIndexOf(separator, StringComparison.Ordinal);
            if (at < 0) continue;
            text = text[(at + separator.Length)..];
            break;
        }
        int template = text.IndexOf('<');
        string name = (template < 0 ? text : text[..template]).Trim();
        return Identifier(name) ? name : null;
    }

    public static Query<NativeCallResults> Find(Repository repo, string callee, string? path, int limit)
    {
        if (!Identifier(callee)) throw new ArgumentException("native callee must be one exact identifier spelling");
        TextQueries.CheckLimit(limit);
        List<NativeCallSite> matches = [];
        List<string> recovered = [], skipped = [];
        bool truncated = false;
        var files = repo.Discover(path);
        if (path != null && (files.Count != 1 || files[0].Relative != RequestedPath(path) || files[0].Language is not (Language.C or Language.Cpp)))
            throw new ArgumentException("native syntax queries require a C/C++ file");
        foreach (var file in files.OrderBy(f => f.Relative, ChangedSnapshot.PathOrder))
        {
            if (file.Language is not (Language.C or Language.Cpp)) continue;
            SourceText source;
            try { source = new SourceText(file); }
            catch (Exception e) when (path == null && e is IOException or InvalidDataException or UnauthorizedAccessException) { continue; }
            SyntaxTree tree;
            try { tree = new(file.Language.Value, source.Bytes); }
            catch (InvalidDataException) { skipped.Add(file.Relative); continue; }
            bool errors = ParseErrors.HasUnsupported(tree);
            if (errors) recovered.Add(file.Relative);
            var names = new NativeCallIndex(tree);
            List<Symbol>? outlines = null;
            for (int n = 0; n < tree.Count; n++)
            {
                if (tree.KindName(n) != "call_expression") continue;
                int fn = names.Field(n, "function");
                if (fn < 0) continue;
                string raw = Encoding.UTF8.GetString(tree.Text(fn)).Trim();
                if (Terminal(raw) != callee) continue;
                if (matches.Count == limit) { truncated = true; break; }
                string kind = tree.KindName(fn) == "identifier" ? "bare_identifier" :
                    raw.Contains("->") || raw.Contains('.') ? "member_syntax" :
                    raw.Contains("::") ? "qualified_syntax" : raw.Contains('<') ? "template_syntax" : "indirect_or_unknown";
                List<CallArgument> args = [];
                int arguments = names.Field(n, "arguments");
                if (arguments >= 0)
                    for (int i = arguments + 1; i < tree[arguments].Next; i = tree[i].Next)
                        if (tree[i].Named) args.Add(new(args.Count, Preview(i), Locate(i)));

                var location = Locate(n);
                outlines ??= errors ? [] : Symbols.FromTree(tree, source);
                var enclosing = outlines.Where(s => s.Location.Start.ByteOffset <= tree[n].Start && s.Location.End.ByteOffset >= tree[n].End)
                    .MinBy(s => s.Location.End.ByteOffset - s.Location.Start.ByteOffset);
                CallAnchor? anchor = enclosing == null ? null : new(enclosing.Name, enclosing.Location);
                CallExpression? expression = null;
                for (int i = tree[n].Parent; i >= 0 && (expression == null || anchor == null); i = tree[i].Parent)
                {
                    string astKind = tree.KindName(i);
                    if (expression == null && astKind is "binary_expression" or "conditional_expression" or "assignment_expression" or
                        "init_declarator" or "return_statement" or "expression_statement")
                        expression = new(astKind, Preview(i), Locate(i));
                    if (anchor == null && astKind == "function_definition" && Declarator(tree, names, i) is {} name)
                        anchor = new(name, Locate(i));
                }
                string[] ambiguity = kind == "bare_identifier" ? ["semantic_target_not_resolved", "macro_origin_unknown"] :
                    ["semantic_target_not_resolved", "macro_origin_unknown", kind + "_dispatch_or_binding"];
                matches.Add(new(raw, kind, Preview(n), args, expression, anchor, ambiguity, location));
            }
            if (truncated) break;
            Location Locate(int i) => source.Locate(tree[i].Start, tree[i].End);
            string Preview(int i) => source.Preview(tree[i].Start, tree[i].End);
        }
        var query = new Dictionary<string, string> { ["callee"] = callee, ["limit"] = limit.ToString(CultureInfo.InvariantCulture),
            ["path"] = path == null ? "*" : files[0].Relative };
        return new(".", "find_native_call_sites", new("ast", "tree-sitter c-family syntactic call inventory"), truncated,
            new(query, Limitations, skipped.Count == 0 ? null : skipped, recovered.Count == 0 ? null : recovered, matches));
    }

    private static string RequestedPath(string path)
    {
        path = path.Replace('\\', '/');
        while (path.StartsWith("./", StringComparison.Ordinal)) path = path[2..];
        return path;
    }

    private static string? Declarator(SyntaxTree tree, NativeCallIndex names, int function)
    {
        int node = names.Field(function, "declarator");
        if (node < 0) return null;
        for (int child; (child = names.Field(node, "declarator")) >= 0;) node = child;
        if (Terminal(Encoding.UTF8.GetString(tree.Text(node))) is {} name) return name;
        for (int i = node; i < tree[node].Next; i++)
            if (tree.KindName(i) == "identifier") return Encoding.UTF8.GetString(tree.Text(i)).Trim();
        return null;
    }
}
