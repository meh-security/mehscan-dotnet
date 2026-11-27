using AstGrep;
using System.Text;

namespace Mehscan;

internal sealed class RubySyntax(SourceText source, SyntaxTree tree)
{
    private readonly Dictionary<int, string?> namespaces = [];
    public void DeclareNamespace(int n, string? name) => namespaces.Add(n, name);

    public string? Owner(int n)
    {
        for (int i = tree[n].Parent; i >= 0; i = tree[i].Parent)
            if (namespaces.TryGetValue(i, out var name)) return name;
        return null;
    }

    public SyntaxTree Tree => tree;
    public string Kind(int n) => n < 0 ? "" : tree.KindName(n);
    public string Text(int n) => n < 0 ? "" : Encoding.UTF8.GetString(tree.Text(n));
    public SourceMatch Capture(int n) => source.Match(tree[n].Start, tree[n].End, false);
    public Location Location(int n) => source.Locate(tree[n].Start, tree[n].End);

    public IEnumerable<int> Children(int n)
    {
        if (n < 0) yield break;
        for (int i = n + 1; i < tree[n].Next; i = tree[i].Next)
            if (tree[i].Named && Kind(i) != "comment") yield return i;
    }

    public IEnumerable<int> Ancestors(int n)
    {
        for (int i = tree[n].Parent; i >= 0; i = tree[i].Parent) yield return i;
    }

    public int Field(int n, string name)
    {
        if (n >= 0)
            for (int i = n + 1; i < tree[n].Next; i = tree[i].Next)
                if (tree.FieldName(i) == name) return i;
        return -1;
    }

    public int[] Arguments(int call) => Children(Field(call, "arguments")).ToArray();

    public string? Constant(int n)
    {
        if (n < 0) return null;
        if (Kind(n) == "constant") return Text(n);
        int root = n;
        while (Kind(n) == "scope_resolution")
        {
            if (Kind(Field(n, "name")) != "constant") return null;
            n = Field(n, "scope");
            if (n < 0) break;
        }
        if (n >= 0 && Kind(n) != "constant") return null;
        return string.Concat(Text(root).Where(c => !char.IsWhiteSpace(c)));
    }

    public bool Interpolated(int n) => Kind(n) == "string" && Children(n).Any(c => Kind(c) == "interpolation");

    public bool ContainsName(int n, string kind, string name)
    {
        if (n >= 0)
            for (int i = n; i < tree[n].Next; i++)
                if (Kind(i) == kind && Text(i) == name) return true;
        return false;
    }
}
