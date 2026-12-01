namespace Mehscan;

internal sealed partial class RubyOperations
{
    private const int OperandDepth = 6;
    private readonly Dictionary<int, ILookup<string, int>> localWrites = [];
    private sealed record RequestOrigin(int Node, PathStep[] Steps);

    private int LocalValue(int n)
    {
        int method = MethodScope(n);
        if (Kind(method) != "method" || syntax.Ancestors(n).TakeWhile(i => i != method)
            .Any(i => Kind(i) is "block" or "do_block" or "lambda" or "for")) return -1;
        if (!localWrites.TryGetValue(method, out var writes))
        {
            var assignments = new List<(string Name, int Node)>();
            for (int i = method + 1; i < syntax.Tree[method].Next; i++)
            {
                if (Kind(i) is "method" or "singleton_method" or "class" or "module")
                {
                    i = syntax.Tree[i].Next - 1;
                    continue;
                }
                if (Kind(i) is not ("assignment" or "operator_assignment")) continue;
                int target = Field(i, "left");
                if (Kind(target) == "identifier") assignments.Add((syntax.Text(target), i));
                if (Kind(target) == "left_assignment_list")
                    foreach (int item in syntax.Children(target))
                        if (Kind(item) == "identifier") assignments.Add((syntax.Text(item), i));
            }
            localWrites.Add(method, writes = assignments.ToLookup(a => a.Name, a => a.Node, StringComparer.Ordinal));
        }

        int body = Field(method, "body");
        int write = writes[syntax.Text(n)].LastOrDefault(i => i < n, -1);
        if (write < 0 || Kind(write) != "assignment" || Kind(Field(write, "left")) != "identifier" ||
            syntax.Tree[write].Parent != body || syntax.Tree[write].Next > n) return -1;
        return Field(write, "right");
    }

    private bool ConstructedString(int n, int depth = 0)
    {
        if (n < 0 || depth >= OperandDepth) return false;
        return Kind(n) switch
        {
            "string" => syntax.Interpolated(n),
            "identifier" => ConstructedString(LocalValue(n), depth + 1),
            "parenthesized_statements" or "then" or "else" when syntax.Children(n).ToArray() is [var value] =>
                ConstructedString(value, depth + 1),
            "binary" when FieldText(n, "operator") == "+" => ComposedString(Field(n, "left"), Field(n, "right"), depth + 1),
            "conditional" or "if" or "unless" =>
                ConstructedString(Field(n, "consequence"), depth + 1) ||
                ConstructedString(Field(n, "alternative"), depth + 1),
            _ => false
        };
    }

    private bool ComposedString(int left, int right, int depth) =>
        (Kind(left) == "string" || Kind(right) == "string" || ConstructedString(left, depth) || ConstructedString(right, depth)) &&
        !(FixedString(left, depth) && FixedString(right, depth));

    private bool FixedString(int n, int depth = 0) => depth < OperandDepth && Kind(n) switch
    {
        "string" => !syntax.Interpolated(n),
        "binary" when FieldText(n, "operator") == "+" =>
            FixedString(Field(n, "left"), depth + 1) && FixedString(Field(n, "right"), depth + 1),
        "parenthesized_statements" when syntax.Children(n).ToArray() is [var value] => FixedString(value, depth + 1),
        _ => false
    };

    private IEnumerable<RequestOrigin> RequestOperands(int n, int depth = 0)
    {
        if (n < 0 || depth >= OperandDepth) yield break;
        if (RequestParameter(n))
        {
            yield return new(n, []);
            yield break;
        }
        if (Kind(n) == "identifier")
        {
            int value = LocalValue(n);
            if (value >= 0)
                foreach (var origin in RequestOperands(value, depth + 1))
                    yield return origin with { Steps = [.. origin.Steps, new(origin.Steps.Length == 0 ? "assignment" : "alias",
                        syntax.Location(syntax.Tree[value].Parent), null, syntax.Text(n))] };
            yield break;
        }
        IEnumerable<int> inputs = Kind(n) switch
        {
            "string" => syntax.Children(n).Where(i => Kind(i) == "interpolation").SelectMany(syntax.Children),
            "parenthesized_statements" or "then" or "else" when syntax.Children(n).ToArray() is [var value] => [value],
            "binary" when FieldText(n, "operator") == "+" => [Field(n, "left"), Field(n, "right")],
            "conditional" or "if" or "unless" => [Field(n, "consequence"), Field(n, "alternative")],
            "call" when !project.Defines("URI") && syntax.Constant(Field(n, "receiver")) == "::URI" &&
                FieldText(n, "method") == "parse" && syntax.Arguments(n) is [var uri] => [uri],
            _ => []
        };
        foreach (int input in inputs)
        foreach (var origin in RequestOperands(input, depth + 1))
            yield return origin;
    }
}
