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
                bool native = Literal(AnnotationValue(annotation, "nativeQuery")).Value is BooleanLiteral { Value: true };
                Add(annotation, "java-spring-data-custom-query", "sensitive_operation", "database_query",
                    new() { ["query"] = annotation }, ["CWE-89"], ["database", "spring-data", native ? "native-query" : "jpql-query"], "high", PersistenceEngine);
                if (RepositoryQueryText(AnnotationValue(annotation, "value")) is not {} text) continue;
                var placeholders = NamedQuerySlots(text).ToHashSet(StringComparer.Ordinal);
                bool bound = Parameters(method).SelectMany(Annotations).Any(bind => AnnotationIs(bind, RepositoryParam) &&
                    Literal(AnnotationValue(bind, "value")).Value is StringLiteral name && placeholders.Contains(name.Value));
                if (bound)
                    Add(annotation, "java-spring-data-named-parameter-control", "validation", "sql_parameterization", [], ["CWE-89"],
                        ["database", "spring-data", "named-parameter"], "high", PersistenceEngine);
            }
        }
    }

    private string? RepositoryQueryText(int n, int depth = 0)
    {
        if (depth >= 8 || !Valid(n)) return null;
        n = Unwrap(n);
        if (Kind(n) == "string_literal")
        {
            if (Named(n).Any(child => Kind(child) == "string_interpolation")) return null;
            if (Literal(n).Value is StringLiteral literal) return literal.Value;
            string block = Text(n);
            // Indentation does not affect named placeholders. Leave escaped text blocks unresolved.
            return block.Length >= 6 && block.StartsWith("\"\"\"", StringComparison.Ordinal) &&
                block.EndsWith("\"\"\"", StringComparison.Ordinal) && !block.Contains('\\') ? block[3..^3] : null;
        }
        if (Kind(n) == "binary_expression" && FieldText(n, "operator") == "+")
            return RepositoryQueryText(Field(n, "left"), depth + 1) is {} left &&
                RepositoryQueryText(Field(n, "right"), depth + 1) is {} right ? left + right : null;
        if (Lookup(n) is not { IsField: true, Value: >= 0 } binding || writes.ContainsKey(binding.Name)) return null;
        int declaration = tree[tree[binding.Name].Parent].Parent;
        return Kind(declaration) == "constant_declaration" || HasModifier(declaration, "final")
            ? RepositoryQueryText(binding.Value, depth + 1) : null;
    }

    private static IEnumerable<string> NamedQuerySlots(string text)
    {
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c is '\'' or '"')
            {
                while (++i < text.Length)
                {
                    if (text[i] != c) continue;
                    if (i + 1 < text.Length && text[i + 1] == c) { i++; continue; }
                    break;
                }
            }
            else if (c == '-' && i + 1 < text.Length && text[i + 1] == '-')
            {
                while (++i < text.Length && text[i] is not ('\r' or '\n')) { }
            }
            else if (c == '/' && i + 1 < text.Length && text[i + 1] == '*')
            {
                int end = text.IndexOf("*/", i + 2, StringComparison.Ordinal);
                if (end < 0) yield break;
                i = end + 1;
            }
            else if (c == ':' && (i == 0 || text[i - 1] != ':') && i + 1 < text.Length &&
                (char.IsAsciiLetter(text[i + 1]) || text[i + 1] == '_'))
            {
                int end = i + 2;
                while (end < text.Length && (char.IsAsciiLetterOrDigit(text[end]) || text[end] == '_')) end++;
                yield return text[(i + 1)..end];
                i = end - 1;
            }
        }
    }
}
