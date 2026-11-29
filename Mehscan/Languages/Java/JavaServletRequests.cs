namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string AuthDetailsSource = "org.springframework.security.authentication.AuthenticationDetailsSource";
    private static readonly string[] ServletRequestSdkTypes =
    [
        "jakarta.servlet.http.HttpServletRequest", "javax.servlet.http.HttpServletRequest",
        "jakarta.servlet.http.HttpServletRequestWrapper", "javax.servlet.http.HttpServletRequestWrapper"
    ];

    private bool ServletRequestType(int type)
    {
        string text = Text(type);
        return TypeAny(text, ServletRequestSdkTypes, type) ||
            !(nestedTypes.TryGetValue(text, out var owners) && owners.Any(owner => Contains(owner, type))) &&
            project.IsServletRequest(TypeReference(text));
    }

    private bool ServletRequest(int receiver, int depth = 0)
    {
        if (depth >= 5) return false;
        if (Kind(receiver) == "parenthesized_expression") return ServletRequest(Named(receiver).FirstOrDefault(-1), depth + 1);
        if (Kind(receiver) is "object_creation_expression" or "cast_expression") return ServletRequestType(Field(receiver, "type"));
        if (Lookup(receiver) is not {} binding) return false;
        if (binding.Type < 0) return AuthDetailsRequest(binding);
        return ServletRequestType(binding.Type) || Text(binding.Type) == "var" && Stable(binding, receiver) && ServletRequest(binding.Value, depth + 1);
    }

    private bool AuthDetailsRequest(Binding binding)
    {
        int lambda = binding.Scope;
        if (Kind(lambda) != "lambda_expression" || SingleInferredParameter(lambda) != binding.Name) return false;
        int expression = lambda;
        int container = tree[expression].Parent;
        while (Kind(container) == "parenthesized_expression")
        {
            expression = container;
            container = tree[expression].Parent;
        }
        int type = Kind(container) switch
        {
            "return_statement" => Field(Ancestor(container, kind => MethodDeclaration(kind) || kind == "lambda_expression"), "type"),
            "variable_declarator" when Field(container, "value") == expression => Field(tree[container].Parent, "type"),
            "cast_expression" when Field(container, "value") == expression => Field(container, "type"),
            _ => -1
        };
        if (Kind(type) != "generic_type" || !TypeMatches(Text(type), AuthDetailsSource, type)) return false;
        int typeArguments = Named(type).LastOrDefault(-1);
        return Kind(typeArguments) == "type_arguments" && Named(typeArguments).ToArray() is [int request, _] && ServletRequestType(request);
    }
}
