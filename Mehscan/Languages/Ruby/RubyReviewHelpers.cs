namespace Mehscan;

internal sealed class RubyReviewHelpers(RubySyntax syntax)
{
    internal IEnumerable<(string Name, Location Location)> Definitions(Location anchor, IEnumerable<Location> operands, int limit)
    {
        int call = FindNode(anchor);
        if (call < 0) yield break;
        int method = syntax.Ancestors(call).FirstOrDefault(n => syntax.Kind(n) is "method" or "singleton_method", -1);
        if (syntax.Kind(method) != "method") yield break;
        int body = syntax.Tree[method].Parent;
        int owner = syntax.Tree[body].Parent;
        if (syntax.Kind(owner) is not ("class" or "module") || syntax.Field(owner, "body") != body) yield break;

        var definitions = syntax.Children(body).Where(n => syntax.Kind(n) is "method" or "alias")
            .ToLookup(n => syntax.Text(syntax.Field(n, "name")), StringComparer.Ordinal);
        var direct = operands.Where(location => location.Path == anchor.Path &&
                location.Start.ByteOffset >= anchor.Start.ByteOffset && location.End.ByteOffset <= anchor.End.ByteOffset)
            .Select(FindNode).Where(n => n >= 0).SelectMany(n => Calls(n, method, definitions))
            .Where(n => n != method).Distinct().Take(limit).ToArray();
        var nested = direct.SelectMany(helper => Calls(syntax.Field(helper, "body"), helper, definitions));
        foreach (int helper in direct.Concat(nested).Where(n => n != method).Distinct().Take(limit))
            yield return (syntax.Text(syntax.Field(helper, "name")), syntax.Location(helper));
    }

    private int FindNode(Location location)
    {
        for (int n = 0; n < syntax.Tree.Count && syntax.Tree[n].Start <= location.Start.ByteOffset; n++)
            if (syntax.Tree[n].Named && syntax.Tree[n].Start == location.Start.ByteOffset &&
                syntax.Tree[n].End == location.End.ByteOffset) return n;
        return -1;
    }

    private IEnumerable<int> Calls(int root, int method, ILookup<string, int> definitions)
    {
        if (root < 0) yield break;
        for (int n = root; n < syntax.Tree[root].Next; n++)
        {
            if (syntax.Kind(n) is "method" or "singleton_method" or "class" or "module" or "singleton_class")
            {
                n = syntax.Tree[n].Next - 1;
                continue;
            }
            int name = CallName(n);
            if (name < 0) continue;
            string text = syntax.Text(name);
            if (definitions[text].Take(2).ToArray() is not [var target] || syntax.Kind(target) != "method" ||
                syntax.Tree[target].End - syntax.Tree[target].Start > 4096 ||
                syntax.Children(syntax.Field(target, "parameters")).Any() ||
                syntax.Kind(n) == "identifier" && HasLocalBinding(method, text)) continue;
            yield return target;
        }
    }

    private int CallName(int node)
    {
        if (syntax.Kind(node) == "call")
            return syntax.Kind(syntax.Field(node, "receiver")) is "" or "self" &&
                !syntax.Children(syntax.Field(node, "arguments")).Any() && syntax.Field(node, "block") < 0
                ? syntax.Field(node, "method") : -1;
        if (syntax.Kind(node) != "identifier") return -1;
        int parent = syntax.Tree[node].Parent;
        return syntax.Kind(parent) switch
        {
            "call" when syntax.Field(parent, "receiver") == node => node,
            "pair" when syntax.Field(parent, "value") == node => node,
            "assignment" when syntax.Field(parent, "right") == node => node,
            "argument_list" or "body_statement" or "block_body" or "interpolation" or "return" or
                "if" or "unless" or "then" or "else" or "elsif" or "binary" or "unary" or "parenthesized_statements" => node,
            _ => -1
        };
    }

    private bool HasLocalBinding(int method, string name)
    {
        for (int n = method + 1; n < syntax.Tree[method].Next; n++)
        {
            int binding = syntax.Kind(n) switch
            {
                "method_parameters" or "block_parameters" or "exception_variable" or "in_clause" => n,
                "assignment" or "operator_assignment" => syntax.Field(n, "left"),
                "for" => syntax.Field(n, "pattern"),
                _ => -1
            };
            if (syntax.ContainsName(binding, "identifier", name)) return true;
        }
        return false;
    }
}
