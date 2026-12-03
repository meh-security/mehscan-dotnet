using System.Runtime.InteropServices;
using TreeSitter.Grammars.Mehscan;

namespace AstGrep;

public enum Language { C, Cpp, Csharp, Java, Kotlin, Javascript, Typescript, Tsx, Python, Php, Go, Rust, Ruby, Html }

// Compact depth-first rows used by the structural matcher.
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
    private static readonly int LanguageCount = Enum.GetValues<Language>().Length;
    private readonly TreeSitter.Language grammar;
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
    public string KindName(int index) => grammar.SymbolName(nodes[index].Kind)!;
    public string? FieldName(int index) => grammar.FieldNameForId(nodes[index].Field);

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

    public SyntaxTree(Language language, byte[] utf8) : this(language, utf8, null) { }

    internal ReadOnlySpan<SyntaxNode> Rows => nodes;

    internal SyntaxTree(Language language, byte[] utf8, SyntaxNode[]? parsedRows)
    {
        Language = language;
        source = utf8;
        grammar = language switch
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
            Language.Kotlin => KotlinGrammar.Language,
            Language.Ruby => RubyGrammar.Language,
            _ => throw new ArgumentOutOfRangeException(nameof(language))
        };
        if (parsedRows != null)
        {
            nodes = parsedRows;
            return;
        }
        var pool = parsers ??= new TreeSitter.Parser?[LanguageCount];
        var worker = pool[(int)language] ??= new TreeSitter.Parser(grammar);
        nodes = worker.ParseRows(utf8);
    }

    // A parser owns mutable scratch storage. A synchronous worker can reuse
    // it after a completed parse, once Reset has released its input and stack.
    [ThreadStatic] private static TreeSitter.Parser?[]? parsers;
}
