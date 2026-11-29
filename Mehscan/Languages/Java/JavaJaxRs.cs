namespace Mehscan;

internal sealed partial class JavaDocument
{
    internal const string JaxRsEntrypoint = "java-jax-rs-entrypoint";
    private const string JakartaRest = "jakarta.ws.rs.";
    private const string JavaxRest = "javax.ws.rs.";
    private static readonly string[] JaxRsMethods = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

    private bool JaxRsAnnotation(int annotation, string name) =>
        AnnotationIs(annotation, JakartaRest + name) || AnnotationIs(annotation, JavaxRest + name);

    private string? JaxRsMethod(int annotation)
    {
        string name = ShortName(FieldText(annotation, "name"));
        return JaxRsMethods.Contains(name) && JaxRsAnnotation(annotation, name) ? name : null;
    }

    private void CollectJaxRsEntrypoints()
    {
        if (tree.Source.IndexOf(".ws.rs."u8) < 0) return;
        var resourcePaths = new Dictionary<int, int>();
        foreach (int method in methods)
        {
            if (Kind(method) != "method_declaration" || Field(method, "body") < 0 || !Valid(method)) continue;
            foreach (int annotation in Annotations(method))
            {
                if (JaxRsMethod(annotation) is not {} verb || !HasModifier(method, "public")) continue;
                int owner = Ancestor(method, TypeDeclaration);
                if (!resourcePaths.TryGetValue(owner, out int resourcePath))
                {
                    resourcePath = PathValue(Annotations(owner));
                    resourcePaths.Add(owner, resourcePath);
                }
                int route = PathValue(Annotations(method));
                if (resourcePath < 0 && route < 0) continue;
                Add(annotation, JaxRsEntrypoint, "entrypoint", "http_request_handling",
                    new() { ["resource_path"] = resourcePath, ["route"] = route }, ["CWE-306", "CWE-862"],
                    ["http", "entrypoint", "jax-rs", "http-method:" + verb], "high", FrameworkEngine);
            }
        }

        int PathValue(IEnumerable<int> annotations) => AnnotationValue(annotations.FirstOrDefault(a => JaxRsAnnotation(a, "Path"), -1), "value");
    }
}
