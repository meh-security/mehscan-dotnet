using System.Runtime.InteropServices;
using static AstGrep.Native;

namespace AstGrep;

public enum Language { C, Cpp, Csharp, Java, Kotlin, Javascript, Typescript, Tsx, Python, Php, Go, Rust, Ruby }

public readonly record struct SyntaxNode(ushort Kind, int Start, int End, int Parent, ushort Field, bool Named, bool Missing, bool Extra, bool HasError)
{
    // The first index after this subtree in a depth-first traversal.
    public int Next { get; internal init; }
}

public sealed class SyntaxTree
{
    private readonly nint grammar;
    private readonly Dictionary<ushort, string> kindNames = [];
    private readonly Dictionary<ushort, string> fieldNames = [];
    private readonly List<SyntaxNode> nodes = [];
    private readonly byte[] source;
    public Language Language { get; }
    public int Count => nodes.Count;
    public ReadOnlySpan<byte> Source => source;
    public SyntaxNode this[int index] => nodes[index];
    public ReadOnlySpan<byte> Text(int index) => source.AsSpan(nodes[index].Start, nodes[index].End - nodes[index].Start);
    public string KindName(int index)
    {
        ushort kind = nodes[index].Kind;
        if (!kindNames.TryGetValue(kind, out string? name))
            kindNames[kind] = name = Marshal.PtrToStringUTF8(ts_language_symbol_name(grammar, kind))!;
        return name;
    }

    public string? FieldName(int index)
    {
        ushort field = nodes[index].Field;
        if (field == 0) return null;
        if (!fieldNames.TryGetValue(field, out string? name))
            fieldNames[field] = name = Marshal.PtrToStringUTF8(ts_language_field_name_for_id(grammar, field))!;
        return name;
    }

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
        grammar = language switch
        {
            Language.C => tree_sitter_c(), Language.Cpp => tree_sitter_cpp(),
            Language.Csharp => tree_sitter_c_sharp(), Language.Java => tree_sitter_java(),
            Language.Kotlin => tree_sitter_kotlin(), Language.Javascript => tree_sitter_javascript(),
            Language.Typescript => tree_sitter_typescript(), Language.Tsx => tree_sitter_tsx(),
            Language.Python => tree_sitter_python(), Language.Php => tree_sitter_php(),
            Language.Go => tree_sitter_go(), Language.Rust => tree_sitter_rust(),
            Language.Ruby => tree_sitter_ruby(), _ => throw new ArgumentOutOfRangeException(nameof(language))
        };
        var parser = ts_parser_new();
        nint tree = 0;
        try
        {
            if (ts_parser_set_language(parser, grammar) == 0)
                throw new InvalidDataException($"Incompatible {language} grammar");
            fixed (byte* buffer = utf8)
                tree = ts_parser_parse_string(parser, 0, buffer, (uint)utf8.Length);
            if (tree == 0) throw new InvalidDataException($"Could not parse {language} source");
            ReadNodes(ts_tree_root_node(tree));
        }
        finally
        {
            if (tree != 0) ts_tree_delete(tree);
            ts_parser_delete(parser);
        }
    }

    private void ReadNodes(Node root)
    {
        var cursor = ts_tree_cursor_new(root);
        try
        {
            int parent = -1;
            while (true)
            {
                var node = ts_tree_cursor_current_node(ref cursor);
                int index = nodes.Count;
                nodes.Add(new(ts_node_symbol(node), (int)ts_node_start_byte(node), (int)ts_node_end_byte(node),
                    parent, ts_tree_cursor_current_field_id(ref cursor), ts_node_is_named(node) != 0, ts_node_is_missing(node) != 0,
                    ts_node_is_extra(node) != 0, ts_node_has_error(node) != 0));
                if (ts_tree_cursor_goto_first_child(ref cursor) != 0)
                {
                    parent = index;
                    continue;
                }
                while (true)
                {
                    nodes[index] = nodes[index] with { Next = nodes.Count };
                    if (ts_tree_cursor_goto_next_sibling(ref cursor) != 0) break;
                    if (ts_tree_cursor_goto_parent(ref cursor) == 0) return;
                    index = parent;
                    parent = nodes[index].Parent;
                }
            }
        }
        finally { ts_tree_cursor_delete(ref cursor); }
    }
}
