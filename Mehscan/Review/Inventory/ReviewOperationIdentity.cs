using AstGrep;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Mehscan;

// Identities are calculated from the same UTF-8 range carried by the evidence.
internal sealed class ReviewOperationIdentity
{
    private readonly byte[] source;
    private readonly string path;
    private readonly Language? language;
    private readonly Lazy<SyntaxTree?> syntax;
    private readonly Lazy<Dictionary<int, string>> lineHashes;
    private readonly Dictionary<(int Start, int End), int> nodes = [];

    private readonly Dictionary<(ushort Kind, int Owner), List<int>> withinOwner = [];
    private int[] owners = [];

    public ReviewOperationIdentity(SourceFile file)
    {
        source = SourceText.ReadBytes(file);
        path = file.Relative;
        language = file.Language;
        syntax = new(() =>
        {
            if (language == null || source.Length > 512 * 1024) return null;
            var tree = new SyntaxTree(language.Value, source);
            if (tree[0].HasError) return null;
            owners = new int[tree.Count];
            for (int n = 0; n < tree.Count; n++)
            {
                var current = tree[n];
                int parent = current.Parent;
                int owner = parent < 0 ? -1 : Owns(tree.KindName(parent)) ? parent : owners[parent];
                owners[n] = owner;
                nodes.TryAdd((current.Start, current.End), n);
                if (!withinOwner.TryGetValue((current.Kind, owner), out var siblings)) withinOwner[(current.Kind, owner)] = siblings = [];
                siblings.Add(n);
            }
            return tree;
        });
        lineHashes = new(() => LineHashes(Encoding.UTF8.GetString(source)));
    }

    public string? LineFingerprint(int line) => lineHashes.Value.GetValueOrDefault(line);

    internal int? CallArgumentPosition(Location argument, Location sink)
    {
        if (language is not (Language.Javascript or Language.Typescript or Language.Tsx) ||
            syntax.Value is not {} tree || !nodes.TryGetValue((argument.Start.ByteOffset, argument.End.ByteOffset), out int node))
            return null;

        int arguments = tree[node].Parent;
        if (arguments < 0 || tree.KindName(arguments) != "arguments") return null;
        int call = tree[arguments].Parent;
        if (call < 0 || tree.KindName(call) != "call_expression" ||
            tree[call].Start != sink.Start.ByteOffset || tree[call].End != sink.End.ByteOffset)
            return null;

        // A call can share its byte range with an expression statement. Count
        // arguments from the actual parent, skipping punctuation and comments.
        int position = 0;
        foreach (int child in tree.Children(arguments))
        {
            if (!tree[child].Named || tree[child].Extra) continue;
            if (child == node) return position;
            position++;
        }
        return null;
    }

    public (JsonObject Operation, bool Stable, bool Ambiguous) For(Location loc, string? symbol, string prefix)
    {
        int lo = loc.Start.ByteOffset, hi = loc.End.ByteOffset;
        if (lo < 0 || hi < lo || hi > source.Length) throw new InvalidDataException("Identity anchor is outside source bytes");
        var operation = new JsonObject { ["path"] = prefix.Length == 0 ? path : prefix + "/" + path };
        operation["language"] = language?.ToString().ToLowerInvariant();
        operation["enclosing_symbol"] = symbol;
        var tree = syntax.Value;
        if (tree != null && nodes.TryGetValue((lo, hi), out int node))
        {
            var tokens = Tokens(tree, node);
            if (tokens.Length <= 128 && tokens.Sum(t => Encoding.UTF8.GetByteCount(t.Text)) <= 4096)
            {
                string[] context = Context(tree, node);
                bool duplicate = withinOwner[(tree[node].Kind, owners[node])].Any(i =>
                    i != node && Context(tree, i).SequenceEqual(context) && Tokens(tree, i).SequenceEqual(tokens));
                operation["tokens"] = new JsonArray(tokens.Select(t => (JsonNode)new JsonObject { ["kind"] = t.Kind, ["text"] = t.Text }).ToArray());
                operation["structural_context"] = ScanReport.Strings(context);
                operation["normalization"] = "typed_ast_tokens/v1";
                return (operation, true, duplicate);
            }
        }
        operation["tokens"] = new JsonArray((JsonNode)new JsonObject { ["kind"] = "exact_source_sha256",
            ["text"] = Convert.ToHexStringLower(SHA256.HashData(source.AsSpan(lo, hi - lo))) });
        operation["structural_context"] = new JsonArray();
        operation["normalization"] = "exact_source_snapshot/v1";
        return (operation, false, false);
    }

    private static bool Owns(string kind) => kind.Contains("function") || kind.Contains("method") || kind.Contains("lambda");

    private static string[] Context(SyntaxTree tree, int n)
    {
        List<string> result = [];
        foreach (int p in tree.Ancestors(n))
        {
            string kind = tree.KindName(p);
            if (Owns(kind)) break;
            if (!(kind.Contains("if") || kind.Contains("case") || kind.Contains("loop") || kind.Contains("for") || kind.Contains("while") ||
                kind.Contains("catch") || kind.Contains("conditional"))) continue;
            string branch = "scope";
            foreach (var field in new[] { "consequence", "alternative", "body", "condition" })
            {
                int child = tree.Field(p, field);
                if (child >= 0 && tree[child].Start <= tree[n].Start && tree[child].End >= tree[n].End) { branch = field; break; }
            }
            result.Add(kind + ":" + branch);
        }
        return [.. result];
    }

    private static (string Kind, string Text)[] Tokens(SyntaxTree tree, int node)
    {
        List<(string, string)> tokens = [];
        for (int n = node; n < tree[node].Next;)
        {
            string kind = tree.KindName(n);
            bool literal = kind.Contains("string") || kind.Contains("char_literal") || kind.Contains("regex") || kind.StartsWith("preproc", StringComparison.Ordinal);
            if (kind.Contains("comment")) { n = tree[n].Next; continue; }
            if (!literal && tree[n].Next > n + 1) { n++; continue; }
            tokens.Add((kind, literal ? "sha256:" + Convert.ToHexStringLower(SHA256.HashData(tree.Text(n))) : Encoding.UTF8.GetString(tree.Text(n))));
            n = tree[n].Next;
        }
        return [.. tokens];
    }

    private static Dictionary<int, string> LineHashes(string source)
    {
        const int width = 100;
        var result = new Dictionary<int, string>();
        // GitHub uses UTF-16 units and a rolling 100-unit window that skips horizontal whitespace.
        for (int i = source.IndexOf('\r'); i >= 0; i = source.IndexOf('\r', i + 1))
            if (i + 1 == source.Length || source[i + 1] != '\n') return result;
        var previous = new char[width];
        var starts = new int[width];
        var seen = new Dictionary<ulong, int>();
        ulong hash = 0, factor = 1;
        for (int i = 0; i < width; i++) factor = unchecked(factor * 37);
        bool first = true, cr = false;
        int index = 0, line = 0;
        for (int i = 0; i <= source.Length; i++)
        {
            char c = i == source.Length ? '\uffff' : source[i];
            if (c is ' ' or '\t' || cr && c == '\n') { cr = false; continue; }
            cr = c == '\r';
            if (cr) c = '\n';
            Emit();
            if (first) starts[index] = ++line;
            first = c == '\n';
            Advance(c);
        }
        for (int i = 0; i < width; i++) { Emit(); Advance('\0'); }
        return result;

        void Emit()
        {
            if (starts[index] == 0) return;
            int count = seen.GetValueOrDefault(hash) + 1;
            seen[hash] = count;
            result[starts[index]] = $"{hash:x}:{count}";
            starts[index] = 0;
        }
        void Advance(char c)
        {
            hash = unchecked(hash * 37 + c - factor * previous[index]);
            previous[index] = c;
            index = (index + 1) % width;
        }
    }
}
