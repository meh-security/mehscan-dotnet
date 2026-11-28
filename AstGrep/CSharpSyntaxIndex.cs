using TreeSitter;
using TreeSitter.Subtrees;

namespace AstGrep;

internal static class CSharpSyntaxIndex
{
    // One frame per open grammar node, including hidden productions. Only a
    // visible node gets a row. Hidden productions pass their field and parent on.
    private struct Frame
    {
        internal int ChildrenHandle, ChildCount, ChildIndex, PreviousEnd, Parent;
        internal uint StructuralIndex;
        internal ushort Field, Production;
    }

    internal static SyntaxNode[] Build(Tree tree)
    {
        var language = tree.Language;
        var child = tree.Root;
        var rows = GC.AllocateUninitializedArray<SyntaxNode>(checked(1 + (int)child.VisibleDescendantCount));
        Span<Frame> frames = stackalloc Frame[32];
        int depth = 0, count = 0, parent = -1;
        int start = (int)child.Padding.Bytes;
        ushort alias = 0, field = 0;
        while (true)
        {
            int end = start + (int)child.Size.Bytes;
            if (depth == 0 || child.Visible || alias != 0)
            {
                ushort kind = language.PublicSymbol(alias == 0 ? child.Symbol : alias);
                bool named = alias == 0 ? child.Named : language.GetSymbolMetadata(alias).Named;
                rows[count] = new SyntaxNode(kind, start, end, parent, field, named, child.IsMissing,
                    child.Extra, child.ErrorCost != 0) { Next = count + 1 + (int)child.VisibleDescendantCount };
                parent = count++;
                field = 0;
            }

            if (child.ChildCount > 0 && child.VisibleDescendantCount > 0)
            {
                if (depth == frames.Length)
                {
                    var larger = new Frame[depth * 2];
                    frames.CopyTo(larger);
                    frames = larger;
                }
                ref var heap = ref SubtreeArena.Get(child);
                frames[depth++] = new Frame { ChildrenHandle = heap.ChildrenHandle, ChildCount = (int)heap.ChildCount,
                    PreviousEnd = start, Parent = parent, Field = field, Production = heap.ProductionId };
            }

            while (depth > 0 && frames[depth - 1].ChildIndex == frames[depth - 1].ChildCount)
                depth--;
            if (depth == 0) break;

            ref var frame = ref frames[depth - 1];
            child = SubtreeArena.GetChildren(frame.ChildrenHandle)[frame.ChildIndex];
            // The parent already includes the first child's leading padding.
            start = frame.PreviousEnd + (frame.ChildIndex++ == 0 ? 0 : (int)child.Padding.Bytes);
            frame.PreviousEnd = start + (int)child.Size.Bytes;
            parent = frame.Parent;
            alias = field = 0;
            if (!child.Extra)
            {
                uint index = frame.StructuralIndex++;
                alias = language.AliasAt(frame.Production, index);
                field = frame.Field;
                foreach (var entry in language.FieldMap(frame.Production))
                {
                    if (!entry.Inherited && entry.ChildIndex == index)
                    {
                        field = entry.FieldId;
                        break;
                    }
                }
            }
        }
        GC.KeepAlive(tree);
        if (count != rows.Length)
            throw new InvalidDataException("Tree-sitter index disagrees with its descendant count");
        return rows;
    }
}
