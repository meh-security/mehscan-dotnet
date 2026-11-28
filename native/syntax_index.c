#include <stdint.h>
#include <tree_sitter/api.h>

// Shared with AstGrep.SyntaxNode. All offsets and subtree bounds are exclusive.
typedef struct {
    int32_t start, end, parent, next;
    uint16_t kind, field;
    uint8_t named, missing, extra, has_error;
} SyntaxNodeRow;

_Static_assert(sizeof(SyntaxNodeRow) == 24, "unexpected syntax node layout");

uint32_t mehscan_node_count(const TSTree *tree) {
    return ts_node_descendant_count(ts_tree_root_node(tree));
}

int32_t mehscan_read_nodes(const TSTree *tree, SyntaxNodeRow *rows, int32_t capacity) {
    TSTreeCursor cursor = ts_tree_cursor_new(ts_tree_root_node(tree));
    int32_t parent = -1, count = 0;
    for (;;) {
        if (count >= capacity) break;
        int32_t index = count++;
        TSNode node = ts_tree_cursor_current_node(&cursor);
        rows[index] = (SyntaxNodeRow) {
            (int32_t)ts_node_start_byte(node), (int32_t)ts_node_end_byte(node), parent, 0,
            ts_node_symbol(node), ts_tree_cursor_current_field_id(&cursor),
            ts_node_is_named(node), ts_node_is_missing(node), ts_node_is_extra(node), ts_node_has_error(node)
        };
        if (ts_tree_cursor_goto_first_child(&cursor)) {
            parent = index;
            continue;
        }
        for (;;) {
            rows[index].next = count;
            if (ts_tree_cursor_goto_next_sibling(&cursor)) break;
            if (!ts_tree_cursor_goto_parent(&cursor)) {
                ts_tree_cursor_delete(&cursor);
                return count;
            }
            index = parent;
            parent = rows[index].parent;
        }
    }
    ts_tree_cursor_delete(&cursor);
    return -1;
}
