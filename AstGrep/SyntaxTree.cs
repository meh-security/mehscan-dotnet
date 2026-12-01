using System.Runtime.InteropServices;
using static AstGrep.Native;
using TreeSitter.Grammars.Mehscan;

namespace AstGrep;

public enum Language { C, Cpp, Csharp, Java, Kotlin, Javascript, Typescript, Tsx, Python, Php, Go, Rust, Ruby, Html }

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
    private readonly TreeSitter.Language? managed;
    private readonly Grammar? grammar;
    private readonly SyntaxNode[] nodes;
    private readonly byte[] source;
    private ushort[]? nodeKinds;

    // Root-kind searches read a compact column shared by all rule sets on this
    // document. Build it only when a search can actually skip rows.
    internal int NextCandidate(int start, ReadOnlySpan<ushort> kinds)
    {
        if (kinds.IsEmpty || start == nodes.Length) return start;
        var column = Volatile.Read(ref nodeKinds);
        if (column is null)
        {
            column = GC.AllocateUninitializedArray<ushort>(nodes.Length);
            for (int i = 0; i < nodes.Length; i++) column[i] = nodes[i].Kind;
            column = Interlocked.CompareExchange(ref nodeKinds, column, null) ?? column;
        }
        var tail = column.AsSpan(start);
        int offset = kinds.Length switch
        {
            1 => tail.IndexOf(kinds[0]),
            2 => tail.IndexOfAny(kinds[0], kinds[1]),
            _ => tail.IndexOfAny(kinds[0], kinds[1], kinds[2])
        };
        return offset < 0 ? nodes.Length : start + offset;
    }

    public Language Language { get; }
    public int Count => nodes.Length;
    public ReadOnlySpan<byte> Source => source;
    public SyntaxNode this[int index] => nodes[index];
    public ReadOnlySpan<byte> Text(int index) => source.AsSpan(nodes[index].Start, nodes[index].End - nodes[index].Start);
    public string KindName(int index) => managed is not null
        ? managed.SymbolName(nodes[index].Kind)! : grammar!.KindName(nodes[index].Kind);
    public string? FieldName(int index) => managed is not null
        ? managed.FieldNameForId(nodes[index].Field) : grammar!.FieldName(nodes[index].Field);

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

    internal static void InitializeJavaGrammar() => _ = JavaGrammar.Language;

    public unsafe SyntaxTree(Language language, byte[] utf8)
    {
        Language = language;
        source = utf8;
        if ((uint)language >= Grammars.Length) throw new ArgumentOutOfRangeException(nameof(language));
        managed = language switch
        {
            Language.C => CGrammar.Language,
            Language.Cpp => CppGrammar.Language,
            Language.Csharp => CSharpGrammar.Language,
            Language.Go => GoGrammar.Language,
            Language.Java => JavaGrammar.Language,
            Language.Rust => RustGrammar.Language,
            Language.Javascript => JavaScriptGrammar.Language,
            Language.Typescript => TypeScriptGrammar.Language,
            Language.Tsx => TsxGrammar.Language,
            Language.Html => HtmlGrammar.Language,
            Language.Php => PhpGrammar.Language,
            Language.Python => PythonGrammar.Language,
            Language.Ruby => RubyGrammar.Language,
            _ => null
        };
        if (managed != null)
        {
            var pool = parsers ??= new TreeSitter.Parser?[Grammars.Length];
            var worker = pool[(int)language] ??= new TreeSitter.Parser(managed);
            nodes = worker.ParseRows(utf8);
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
    [ThreadStatic] private static TreeSitter.Parser?[]? parsers;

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
                Language.Kotlin => tree_sitter_kotlin(),
                _ => throw new ArgumentOutOfRangeException(nameof(language))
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
