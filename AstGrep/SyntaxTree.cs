using System.Runtime.InteropServices;
using static AstGrep.Native;

namespace AstGrep;

public enum Language { C, Cpp, Csharp, Java, Kotlin, Javascript, Typescript, Tsx, Python, Php, Go, Rust, Ruby }

// Compact depth-first rows shared by the managed and native tree cursors.
[StructLayout(LayoutKind.Explicit, Size = 24)]
public readonly record struct SyntaxNode(
    [field: FieldOffset(16)] ushort Kind,
    [field: FieldOffset(0)] int Start,
    [field: FieldOffset(4)] int End,
    [field: FieldOffset(8)] int Parent,
    [field: FieldOffset(18)] ushort Field,
    [field: FieldOffset(20)] bool Named,
    [field: FieldOffset(21)] bool Missing,
    [field: FieldOffset(22)] bool Extra,
    [field: FieldOffset(23)] bool HasError)
{
    // The first index after this subtree in a depth-first traversal.
    [field: FieldOffset(12)] public int Next { get; internal init; }
}

public sealed class SyntaxTree
{
    private static readonly Lazy<Grammar>[] Grammars = Enum.GetValues<Language>()
        .Select(language => new Lazy<Grammar>(() => new Grammar(language))).ToArray();
    private readonly Grammar? grammar;
    private readonly SyntaxNode[] nodes;
    private readonly byte[] source;
    public Language Language { get; }
    public int Count => nodes.Length;
    public ReadOnlySpan<byte> Source => source;
    public SyntaxNode this[int index] => nodes[index];
    public ReadOnlySpan<byte> Text(int index) => source.AsSpan(nodes[index].Start, nodes[index].End - nodes[index].Start);
    public string KindName(int index) => grammar is null
        ? TreeSitter.Grammars.Mehscan.CSharpGrammar.Language.SymbolName(nodes[index].Kind)! : grammar.KindName(nodes[index].Kind);
    public string? FieldName(int index) => grammar is null
        ? TreeSitter.Grammars.Mehscan.CSharpGrammar.Language.FieldNameForId(nodes[index].Field) : grammar.FieldName(nodes[index].Field);

    public int Field(int node, string name)
    {
        if (node >= 0)
            for (int i = node + 1; i < nodes[node].Next; i = nodes[i].Next)
                if (FieldName(i) == name) return i;
        return -1;
    }

    public IEnumerable<int> Children(int node)
    {
        if (node < 0) yield break;
        for (int i = node + 1; i < nodes[node].Next; i = nodes[i].Next) yield return i;
    }

    public IEnumerable<int> Ancestors(int node)
    {
        if (node < 0) yield break;
        for (int i = nodes[node].Parent; i >= 0; i = nodes[i].Parent) yield return i;
    }

    public unsafe SyntaxTree(Language language, byte[] utf8)
    {
        Language = language;
        source = utf8;
        if ((uint)language >= Grammars.Length) throw new ArgumentOutOfRangeException(nameof(language));
        if (language == Language.Csharp)
        {
            nodes = ParseCSharp(utf8);
            return;
        }
        grammar = Grammars[(int)language].Value;
        var parser = ts_parser_new();
        nint tree = 0;
        try
        {
            if (ts_parser_set_language(parser, grammar.Handle) == 0)
                throw new InvalidDataException($"Incompatible {language} grammar");
            fixed (byte* buffer = utf8)
                tree = ts_parser_parse_string(parser, 0, buffer, (uint)utf8.Length);
            if (tree == 0) throw new InvalidDataException($"Could not parse {language} source");
            uint count = mehscan_node_count(tree);
            if (count == 0 || count > Array.MaxLength) throw new InvalidDataException("Syntax tree exceeds the supported node count");
            nodes = GC.AllocateUninitializedArray<SyntaxNode>((int)count);
            fixed (SyntaxNode* buffer = nodes)
                if (mehscan_read_nodes(tree, buffer, nodes.Length) != nodes.Length)
                    throw new InvalidDataException("Tree-sitter cursor disagrees with its descendant count");
        }
        finally
        {
            if (tree != 0) ts_tree_delete(tree);
            ts_parser_delete(parser);
        }
    }

    // A parser owns mutable scratch storage. A synchronous worker can reuse
    // it after a completed parse, once Reset has released its input and stack.
    [ThreadStatic] private static TreeSitter.Parser? csharpParser;

    private static SyntaxNode[] ParseCSharp(byte[] source)
    {
        var parser = csharpParser;
        if (parser is null)
        {
            parser = new TreeSitter.Parser();
            if (!parser.SetLanguage(TreeSitter.Grammars.Mehscan.CSharpGrammar.Language))
                throw new InvalidDataException("Incompatible C# grammar");
        }
        csharpParser = null;
        using var tree = parser.ParseString(source) ?? throw new InvalidDataException("Could not parse C# source");
        csharpParser = parser;
        var root = tree.RootNode;
        var rows = GC.AllocateUninitializedArray<SyntaxNode>(checked((int)root.DescendantCount));
        var cursor = new TreeSitter.TreeCursor(root);
        int parent = -1, count = 0;
        while (true)
        {
            int index = count++;
            var node = cursor.CurrentNode;
            rows[index] = new SyntaxNode(node.Symbol, (int)node.StartByte, (int)node.EndByte,
                parent, cursor.CurrentFieldId, node.IsNamed, node.IsMissing, node.IsExtra, node.HasError);
            if (cursor.GotoFirstChild())
            {
                parent = index;
                continue;
            }
            while (true)
            {
                rows[index] = rows[index] with { Next = count };
                if (cursor.GotoNextSibling()) break;
                if (!cursor.GotoParent())
                {
                    if (count != rows.Length)
                        throw new InvalidDataException("Tree-sitter cursor disagrees with its descendant count");
                    return rows;
                }
                index = parent;
                parent = rows[index].Parent;
            }
        }
    }

    // Symbol and field IDs are grammar-wide. Once populated, names can be shared
    // by all scans and all worker threads, even after their trees are released.
    private sealed class Grammar
    {
        internal nint Handle { get; }
        private readonly string?[] kinds;
        private readonly string?[] fields;

        internal Grammar(Language language)
        {
            Handle = language switch
            {
                Language.C => tree_sitter_c(), Language.Cpp => tree_sitter_cpp(),
                Language.Java => tree_sitter_java(),
                Language.Kotlin => tree_sitter_kotlin(), Language.Javascript => tree_sitter_javascript(),
                Language.Typescript => tree_sitter_typescript(), Language.Tsx => tree_sitter_tsx(),
                Language.Python => tree_sitter_python(), Language.Php => tree_sitter_php(),
                Language.Go => tree_sitter_go(), Language.Rust => tree_sitter_rust(),
                Language.Ruby => tree_sitter_ruby(), _ => throw new ArgumentOutOfRangeException(nameof(language))
            };
            kinds = new string?[ts_language_symbol_count(Handle)];
            fields = new string?[ts_language_field_count(Handle) + 1];
        }

        internal string KindName(ushort id) => id < kinds.Length
            ? kinds[id] ??= Marshal.PtrToStringUTF8(ts_language_symbol_name(Handle, id))!
            : Marshal.PtrToStringUTF8(ts_language_symbol_name(Handle, id))!;

        internal string? FieldName(ushort id) => id == 0 ? null :
            fields[id] ??= Marshal.PtrToStringUTF8(ts_language_field_name_for_id(Handle, id));
    }
}
