namespace Mehscan;

internal sealed partial class KotlinDocument
{
    private static readonly string[] IntegerTypes = ["kotlin.Byte", "kotlin.Short", "kotlin.Int", "kotlin.Long"];

    private void AddQueryComposition(int query, Dictionary<string, SourceMatch> captures, List<OperandFact> facts, List<string> tags)
    {
        var original = captures["query"];
        int value = LocalOrigin(query);
        if (value < 0) return;
        if (FixedText(query)) return;
        var parts = QueryParts(value, 0).ToArray();
        if (parts.Length == 0)
        {
            captures["dynamic_operand"] = original;
            return;
        }
        string[] references = parts.Select(Text).Distinct(StringComparer.Ordinal).ToArray();
        captures["dynamic_operand"] = new(references[0], original.Location);
        captures["dynamic_operands"] = new(string.Join(", ", references), original.Location);
        captures["query_composition"] = original;
        tags.AddRange(["dynamic-query-composition", value == query ? "query-composition:inline-expression" : "query-composition:bounded-local-alias"]);
        if (Kind(value) != "string_literal") return;
        var constraints = new List<string>();
        foreach (int part in parts)
        {
            if (Lookup(part) is not { Annotation: >= 0 } binding ||
                IntegerTypes.FirstOrDefault(type => Exact(Text(binding.Annotation), type, binding.Declaration, type: true)) is not {} canonical) return;
            constraints.Add(Text(part) + ": " + canonical);
        }
        tags.Add("dynamic-origin:constrained-scalar");
        facts.Add(new("kotlin_numeric_query_operand", "query_structure", Locate(value), string.Join(", ", constraints),
            ["Only the shown integer representations are constrained. Review query semantics and authorization for this operation."]));
    }

    private IEnumerable<int> QueryParts(int value, int depth)
    {
        if (depth >= MaxDepth) yield break;
        if (Kind(value) == "string_literal")
        {
            foreach (int part in Named(value))
                if (Kind(part) is "interpolated_identifier" or "interpolated_expression")
                    yield return Kind(part) == "interpolated_identifier" ? part : Named(part).FirstOrDefault(part);
        }
        else if (Kind(value) == "additive_expression" && tree.Children(value).Any(c => Text(c) == "+"))
        {
            foreach (int child in Named(value))
            {
                var parts = QueryParts(child, depth + 1).ToArray();
                if (parts.Length == 0 && Literal(child).State != "known") yield return child;
                foreach (int part in parts) yield return part;
            }
        }
    }
}
