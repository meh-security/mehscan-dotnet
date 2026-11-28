namespace Mehscan;

internal sealed partial class JavaDocument
{
    private const string RepositoryQuery = "org.springframework.data.jpa.repository.Query";
    private const string RepositoryParam = "org.springframework.data.repository.query.Param";

    private void CollectRepositoryDeclarations()
    {
        foreach (int method in methods)
        {
            int owner = Ancestor(method, TypeDeclaration);
            if (Kind(owner) != "interface_declaration") continue;
            foreach (int annotation in Annotations(method))
            {
                if (!AnnotationIs(annotation, RepositoryQuery)) continue;
                int operands = Field(annotation, "arguments");
                int named = Named(operands).FirstOrDefault(n => Kind(n) == "element_value_pair" && FieldText(n, "key") == "nativeQuery", -1);
                bool native = Literal(Field(named, "value")).Value is BooleanLiteral { Value: true };
                Add(annotation, "java-spring-data-custom-query", "sensitive_operation", "database_query",
                    new() { ["query"] = annotation }, ["CWE-89"], ["database", "spring-data", native ? "native-query" : "jpql-query"], "high", PersistenceEngine);
                foreach (int parameter in Parameters(method))
                foreach (int bind in Annotations(parameter))
                    if (AnnotationIs(bind, RepositoryParam))
                        Add(bind, "java-spring-data-named-parameter-control", "validation", "sql_parameterization", [], ["CWE-89"],
                            ["database", "spring-data", "named-parameter"], "high", PersistenceEngine);
            }
        }
    }
}
