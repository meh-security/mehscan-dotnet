using System.Runtime.InteropServices;

namespace AstGrep;

internal static unsafe partial class Native
{
    private const string Library = "mehscan_syntax";

    [LibraryImport(Library)] internal static partial nint ts_parser_new();
    [LibraryImport(Library)] internal static partial void ts_parser_delete(nint parser);
    [LibraryImport(Library)] internal static partial byte ts_parser_set_language(nint parser, nint language);
    [LibraryImport(Library)] internal static partial nint ts_parser_parse_string(nint parser, nint oldTree, byte* source, uint length);
    [LibraryImport(Library)] internal static partial void ts_tree_delete(nint tree);
    [LibraryImport(Library)] internal static partial uint mehscan_node_count(nint tree);
    [LibraryImport(Library)] internal static partial int mehscan_read_nodes(nint tree, SyntaxNode* nodes, int capacity);
    [LibraryImport(Library)] internal static partial uint ts_language_symbol_count(nint language);
    [LibraryImport(Library)] internal static partial uint ts_language_field_count(nint language);
    [LibraryImport(Library)] internal static partial nint ts_language_field_name_for_id(nint language, ushort field);
    [LibraryImport(Library)] internal static partial nint ts_language_symbol_name(nint language, ushort symbol);
    [LibraryImport(Library)] internal static partial nint tree_sitter_c();
    [LibraryImport(Library)] internal static partial nint tree_sitter_cpp();
    [LibraryImport(Library)] internal static partial nint tree_sitter_c_sharp();
    [LibraryImport(Library)] internal static partial nint tree_sitter_java();
    [LibraryImport(Library)] internal static partial nint tree_sitter_kotlin();
    [LibraryImport(Library)] internal static partial nint tree_sitter_javascript();
    [LibraryImport(Library)] internal static partial nint tree_sitter_typescript();
    [LibraryImport(Library)] internal static partial nint tree_sitter_tsx();
    [LibraryImport(Library)] internal static partial nint tree_sitter_python();
    [LibraryImport(Library)] internal static partial nint tree_sitter_php();
    [LibraryImport(Library)] internal static partial nint tree_sitter_go();
    [LibraryImport(Library)] internal static partial nint tree_sitter_rust();
    [LibraryImport(Library)] internal static partial nint tree_sitter_ruby();
}
