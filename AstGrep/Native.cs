using System.Runtime.InteropServices;

namespace AstGrep;

internal static unsafe partial class Native
{
    private const string Library = "mehscan_syntax";

    [StructLayout(LayoutKind.Sequential)]
    internal struct Node { private fixed uint context[4]; private nint id, tree; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Cursor { private nint tree, id; private fixed uint context[3]; }

    [LibraryImport(Library)] internal static partial nint ts_parser_new();
    [LibraryImport(Library)] internal static partial void ts_parser_delete(nint parser);
    [LibraryImport(Library)] internal static partial byte ts_parser_set_language(nint parser, nint language);
    [LibraryImport(Library)] internal static partial nint ts_parser_parse_string(nint parser, nint oldTree, byte* source, uint length);
    [LibraryImport(Library)] internal static partial void ts_tree_delete(nint tree);
    [LibraryImport(Library)] internal static partial Node ts_tree_root_node(nint tree);
    [LibraryImport(Library)] internal static partial Cursor ts_tree_cursor_new(Node root);
    [LibraryImport(Library)] internal static partial void ts_tree_cursor_delete(ref Cursor cursor);
    [SuppressGCTransition]
    [LibraryImport(Library)] internal static partial Node ts_tree_cursor_current_node(ref Cursor cursor);
    [LibraryImport(Library)] internal static partial byte ts_tree_cursor_goto_first_child(ref Cursor cursor);
    [LibraryImport(Library)] internal static partial byte ts_tree_cursor_goto_next_sibling(ref Cursor cursor);
    [LibraryImport(Library)] internal static partial byte ts_tree_cursor_goto_parent(ref Cursor cursor);
    [SuppressGCTransition]
    [LibraryImport(Library)] internal static partial uint ts_node_start_byte(Node node);
    [SuppressGCTransition]
    [LibraryImport(Library)] internal static partial uint ts_node_end_byte(Node node);
    [SuppressGCTransition]
    [LibraryImport(Library)] internal static partial ushort ts_node_symbol(Node node);
    [SuppressGCTransition]
    [LibraryImport(Library)] internal static partial byte ts_node_is_named(Node node);
    [SuppressGCTransition]
    [LibraryImport(Library)] internal static partial byte ts_node_is_missing(Node node);
    [SuppressGCTransition]
    [LibraryImport(Library)] internal static partial byte ts_node_is_extra(Node node);
    [SuppressGCTransition]
    [LibraryImport(Library)] internal static partial byte ts_node_has_error(Node node);
    [LibraryImport(Library)] internal static partial ushort ts_tree_cursor_current_field_id(ref Cursor cursor);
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
