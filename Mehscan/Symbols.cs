using AstGrep;
using System.Text;
using System.Text.Json.Serialization;

namespace Mehscan;

internal sealed record Symbol(string Name, string SymbolType, string Signature, string AstKind, Location Location,
    string? Parent, [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool IsImport,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool IsExported, bool? IsPublic);
internal sealed record FileOutline(string Path, string Language, List<Symbol> Symbols);
internal sealed record Enclosing(string EvidenceId, Symbol? Symbol);

internal static class Symbols
{
    private static readonly Provenance Engine = new("ast", "ast-grep-outline 0.45.1");

    private static FileOutline Extract(SourceFile file, SourceText source)
    {
        var language = file.Language ?? throw new InvalidDataException($"{file.Relative} is text-only and has no structural outline");
        var tree = new SyntaxTree(language, source.Bytes);
        if (ParseErrors.HasUnsupported(tree)) throw new InvalidDataException($"could not build outline for {file.Relative}: parser produced ERROR or missing nodes");
        return new(file.Relative, language.ToString().ToLowerInvariant(), FromTree(tree, source));
    }

    internal static List<Symbol> FromTree(SyntaxTree tree, SourceText source)
    {
        List<Symbol> symbols = [];
        foreach (var entry in Outline.Extract(tree))
        {
            var node = tree[entry.Node];
            symbols.Add(new(entry.Name, entry.SymbolType, entry.Signature, tree.KindName(entry.Node),
                source.Locate(node.Start, node.End), entry.Parent, entry.IsImport, entry.IsExported, entry.IsPublic));
        }
        return symbols;
    }

    public static Query<FileOutline> File(Repository repo, string path)
    {
        var file = repo.Discover(path).Single();
        return new(".", "get_file_outline", Engine, false, Extract(file, new SourceText(file)));
    }

    public static Query<Enclosing> At(Repository repo, string path, int line)
    {
        var outline = File(repo, path).Results;
        var symbol = outline.Symbols.Where(s => line >= s.Location.Start.Line && line <= s.Location.End.Line)
            .MinBy(s => s.Location.End.ByteOffset - s.Location.Start.ByteOffset);
        return new(".", "get_enclosing_at", Engine, false, new($"{outline.Path}:{line}", symbol));
    }

    public static Query<List<Symbol>> Find(Repository repo, string name, string? path, string? prefix, int limit, bool imports)
    {
        if (name.Length == 0) throw new ArgumentException("An import or symbol name is required");
        TextQueries.CheckLimit(limit);
        if (path != null && prefix != null) throw new ArgumentException("Choose either --path or --path-prefix");
        var needle = Encoding.UTF8.GetBytes(name);
        bool prefilter = imports ? (char.IsAsciiLetter(name[0]) || name[0] == '_') && name.All(c => char.IsAsciiLetterOrDigit(c) || c == '_') :
            name is not ("exports" or "constructor" or "companion object" or "init");
        List<Symbol> results = [];
        List<string> skipped = [];
        bool truncated = false;
        foreach (var file in repo.Discover(path, prefix: prefix))
        {
            if (file.Language == null) continue;
            try
            {
                var source = new SourceText(file);
                if (prefilter && source.Bytes.AsSpan().IndexOf(needle) < 0) continue;
                foreach (var symbol in Extract(file, source).Symbols)
                {
                    bool matches = imports ? symbol.IsImport && (symbol.Name.Contains(name) || symbol.Signature.Contains(name)) : symbol.Name == name;
                    if (!matches) continue;
                    if (results.Count == limit) { truncated = true; break; }
                    results.Add(symbol);
                }
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                skipped.Add(file.Relative);
            }
            if (truncated) break;
        }
        return new(".", imports ? "find_imports" : "find_symbol", Engine, truncated || skipped.Count > 0, results, skipped.Count > 0 ? skipped : null);
    }
}
