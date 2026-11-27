using AstGrep;

namespace Mehscan;

internal static class ParseErrors
{
    public static bool HasUnsupported(SyntaxTree tree)
    {
        if (!tree[0].HasError) return false;
        for (int i = 0; i < tree.Count; i++)
        {
            if (tree[i].Missing) return true;
            if (tree[i].Kind != ushort.MaxValue) continue;
            if (tree.Language is Language.Typescript or Language.Tsx && tree.Text(i).SequenceEqual("type"u8) &&
                TypeOnlyExport(tree, tree[i].Parent)) continue;
            return true;
        }
        return false;
    }

    // The pinned TS grammar recovers "export type * from" with an ERROR
    // around "type". Only the erased, top-level export shape is admissible.
    private static bool TypeOnlyExport(SyntaxTree tree, int index)
    {
        if (index < 0 || tree[index].Parent != 0 || tree.KindName(index) != "export_statement") return false;
        var children = Children(tree, index);
        if (children.Length is not (5 or 6) || tree.KindName(children[0]) != "export" ||
            !tree.Text(children[1]).SequenceEqual("type"u8) || tree.KindName(children[3]) != "from" ||
            tree.KindName(children[4]) != "string" || tree[children[4]].HasError ||
            children.Length == 6 && tree.KindName(children[5]) != ";") return false;
        if (tree.KindName(children[2]) == "*") return true;
        if (tree.KindName(children[2]) != "namespace_export") return false;
        var names = Children(tree, children[2]);
        return names.Length == 3 && tree.KindName(names[0]) == "*" && tree.KindName(names[1]) == "as" &&
            tree.KindName(names[2]) == "identifier";
    }

    private static int[] Children(SyntaxTree tree, int index)
    {
        List<int> children = [];
        for (int i = index + 1; i < tree[index].Next; i = tree[i].Next)
            if (tree.KindName(i) != "comment") children.Add(i);
        return children.ToArray();
    }
}
