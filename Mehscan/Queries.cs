using AstGrep;
using System.Text;

namespace Mehscan;

internal sealed record Provenance(string Resolution, string Engine);
internal sealed record Query<T>(string Root, string Operation, Provenance Provenance, bool Truncated, T Results,
    List<string>? SkippedFiles = null, List<string>? ParseRecoveredFiles = null, bool? Summary = null)
{
    public string SchemaVersion => "2.1";
}

internal static class Queries
{
    public static Query<SourceMatch> Source(Repository repo, string path, int first, int last)
    {
        var file = repo.Discover(path).Single();
        var result = new SourceText(file).Slice(first, last, out bool truncated);
        return new(".", "get_source", new("textual", "bounded-source-reader"), truncated, result);
    }

    public static Query<List<SourceMatch>> Structural(Repository repo, string? path, Language language, string text, int limit)
    {
        TextQueries.CheckLimit(limit);
        var pattern = language == Language.Php ? PhpPattern(text) : new Pattern(language, text);
        List<SourceMatch> results = [];
        List<string> skipped = [], recovered = [];
        bool truncated = false;
        foreach (var file in repo.Discover(path))
        {
            if (file.Language != language) continue;
            SourceText source;
            try { source = new SourceText(file); }
            catch (Exception e) when (path == null && e is InvalidDataException or IOException or UnauthorizedAccessException)
            {
                skipped.Add(file.Relative);
                continue;
            }
            var tree = new SyntaxTree(language, source.Bytes);
            bool hasErrors = ParseErrors.HasUnsupported(tree);
            if (hasErrors)
            {
                if (language is Language.C or Language.Cpp) recovered.Add(file.Relative);
                else
                {
                    if (path != null) throw new InvalidDataException($"Could not run structural query on {file.Relative}: parser produced ERROR or missing nodes");
                    skipped.Add(file.Relative);
                    continue;
                }
            }
            if (!pattern.CanOccurIn(source.Bytes)) continue;
            var matcher = pattern.ForTree(tree);
            for (int n = 0; n < tree.Count; n++)
            {
                var node = tree[n];
                if (pattern.RootKind is {} kind && node.Kind != kind) continue;
                if (hasErrors && !Complete(tree, n)) continue;
                if (!matcher.Matches(n)) continue;
                if (results.Count == limit) { truncated = true; break; }
                results.Add(source.Match(node.Start, node.End));
            }
            if (truncated) break;
        }
        return new(".", "run_structural_query", new("ast", "ast-grep 0.45.1 ephemeral pattern"),
            truncated || skipped.Count > 0 || recovered.Count > 0, results,
            skipped.Count > 0 ? skipped : null, recovered.Count > 0 ? recovered : null);
    }

    private static bool Complete(SyntaxTree tree, int n)
    {
        if (tree[n].HasError) return false;
        for (int p = tree[n].Parent; p >= 0 && tree.KindName(p) != "function_definition"; p = tree[p].Parent)
            if (tree[p].Kind == ushort.MaxValue) return false;
        return true;
    }

    private static Pattern PhpPattern(string text)
    {
        string context = text.TrimStart().StartsWith("<?php", StringComparison.Ordinal) ? text : "<?php " + text;
        if (!context.TrimEnd().EndsWith(';') && !context.TrimEnd().EndsWith('}')) context += ";";
        var tree = new SyntaxTree(Language.Php, Encoding.UTF8.GetBytes(context));
        int construct = -1;
        for (int i = 1; i < tree.Count; i = tree[i].Next)
        {
            if (!tree[i].Named || tree.KindName(i) is "php_tag" or "comment") continue;
            if (construct >= 0) throw new ArgumentException("PHP structural query requires one code construct");
            construct = i;
        }
        if (construct < 0) throw new ArgumentException("PHP structural query requires one code construct");
        if (tree.KindName(construct) == "expression_statement")
            for (int i = construct + 1; i < tree[construct].Next; i = tree[i].Next)
                if (tree[i].Named && tree.KindName(i) != "variable_name") { construct = i; break; }
        return new(Language.Php, context, tree.KindName(construct));
    }
}
