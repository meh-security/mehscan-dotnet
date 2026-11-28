namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string UriType = "java.net.URI";

    private bool UriCreation(int n)
    {
        if (Kind(n) == "object_creation_expression") return NamedConstruction(n, UriType);
        if (Operation(n) != "create" || !Valid(n)) return false;
        if (StaticCall(n, UriType)) return true;
        int declaration = tree[n].Parent;
        return Kind(declaration) == "variable_declarator" && Text(Receiver(n)) == "URI" && Lookup(Receiver(n)) == null &&
            FieldText(tree[declaration].Parent, "type") == "URI" && UnambiguousSnippetName(n, "URI");
    }
}
