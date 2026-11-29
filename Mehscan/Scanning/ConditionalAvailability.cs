using System.Text;

namespace Mehscan;

// Evaluate literal preprocessor conditions. Unspecified build symbols remain conditional.
internal sealed class ConditionalAvailability
{
    private static readonly Availability Always = new("always");
    private sealed class Region(int start, int end, int parent, int branchGroup, Availability value)
    {
        public readonly int Start = start;
        public int End = end;
        public readonly int Parent = parent;
        public readonly int BranchGroup = branchGroup;
        public Availability Value = value;
    }
    private readonly List<Region> regions = [];

    public ConditionalAvailability(byte[] source, AstGrep.SyntaxTree? tree = null, IReadOnlyDictionary<string, BuildSymbol>? symbols = null)
    {
        var environment = symbols == null ? new(StringComparer.Ordinal) : new Dictionary<string, BuildSymbol>(symbols, StringComparer.Ordinal);
        Stack<(int Region, bool? Covered)> stack = [];
        int cursor = 0, literalEnd = 0;
        for (int start = 0; start < source.Length;)
        {
            int newline = source.AsSpan(start).IndexOf((byte)'\n');
            int end = newline < 0 ? source.Length : start + newline + 1;
            var bytes = source.AsSpan(start, end - start);
            int at = 0;
            while (at < bytes.Length && bytes[at] is (byte)' ' or (byte)'\t' or (byte)'\r' or 11 or 12) at++;
            if (at < bytes.Length && bytes[at] == '#' && !WithinLiteral(start + at))
            {
                string text = Encoding.UTF8.GetString(bytes[(at + 1)..]).Trim();
                while (text.EndsWith('\\') && end < source.Length)
                {
                    int next = source.AsSpan(end).IndexOf((byte)'\n');
                    int limit = next < 0 ? source.Length : end + next + 1;
                    text = text[..^1] + Encoding.UTF8.GetString(source.AsSpan(end, limit - end)).TrimEnd();
                    end = limit;
                }
                Directive(text, start, end);
            }
            start = end;
        }
        foreach (var (region, _) in stack) regions[region].Value = regions[region].Value with { State = "unknown" };

        bool WithinLiteral(int position)
        {
            if (tree == null) return false;
            while (cursor < tree.Count && tree[cursor].Start <= position)
            {
                if (tree[cursor].End > position && tree.KindName(cursor) is "comment" or "string_literal" or "raw_string_literal")
                    literalEnd = Math.Max(literalEnd, tree[cursor].End);
                cursor++;
            }
            return literalEnd > position;
        }

        void Directive(string text, int start, int end)
        {
            int split = 0;
            while (split < text.Length && (char.IsAsciiLetter(text[split]) || text[split] == '_')) split++;
            string name = text[..split], expression = text[split..].Trim();
            int comment = expression.IndexOf("//", StringComparison.Ordinal);
            if (comment >= 0) expression = expression[..comment].TrimEnd();
            comment = expression.IndexOf("/*", StringComparison.Ordinal);
            if (comment >= 0 && expression.EndsWith("*/", StringComparison.Ordinal)) expression = expression[..comment].TrimEnd();
            bool? truth, covered;
            int branchGroup = regions.Count;
            switch (name)
            {
                case "if": case "ifdef": case "ifndef":
                    truth = name == "if" ? Evaluate(expression, environment) :
                        environment.TryGetValue(expression, out var symbol) ? name == "ifdef" == symbol.Defined : null;
                    covered = truth;
                    break;
                case "elif": case "elifdef": case "elifndef": case "else": case "endif":
                    if (!stack.TryPop(out var previous)) return;
                    regions[previous.Region].End = start;
                    if (name == "endif") return;
                    branchGroup = regions[previous.Region].BranchGroup;
                    bool? next = name switch
                    {
                        "else" => true,
                        "elif" => Evaluate(expression, environment),
                        _ => environment.TryGetValue(expression, out var nextSymbol) ? name == "elifdef" == nextSymbol.Defined : null
                    };
                    truth = !previous.Covered & next;
                    covered = previous.Covered | next;
                    if (name == "else") expression = "else";
                    break;
                case "define": case "undef":
                    if (tree == null) return;
                    int separator = expression.AsSpan().IndexOfAny(' ', '\t', '(');
                    string macro = separator < 0 ? expression : expression[..separator];
                    if (!NativeCallIndex.Identifier(macro)) return;
                    string state = stack.TryPeek(out var active) ? regions[active.Region].Value.State : "always";
                    if (state == "excluded") return;
                    if (state != "always") { environment.Remove(macro); return; }
                    environment[macro] = new(name == "define", separator >= 0 && expression[separator] != '(' ?
                        expression[(separator + 1)..].Trim() : null);
                    return;
                default: return;
            }
            int parent = stack.TryPeek(out var frame) ? frame.Region : -1;
            var value = Combine(parent < 0 ? Always : regions[parent].Value, truth, expression);
            stack.Push((regions.Count, covered));
            regions.Add(new(end, source.Length, parent, branchGroup, value));
        }
    }

    private static bool? Evaluate(ReadOnlySpan<char> value, Dictionary<string, BuildSymbol> environment, int depth = 0)
    {
        value = value.Trim();
        if (value.IsEmpty || depth >= 16) return null;
        int balance = 0, split = -1;
        bool outer = value[0] == '(' && value[^1] == ')';
        for (int i = 0; i < value.Length; i++)
        {
            if (value[i] == '(') balance++;
            else if (value[i] == ')')
            {
                if (--balance < 0) return null;
                if (balance == 0 && i < value.Length - 1) outer = false;
            }
            else if (balance == 0 && i + 1 < value.Length)
            {
                if (value[i] == '|' && value[i + 1] == '|')
                    return Evaluate(value[..i], environment, depth + 1) | Evaluate(value[(i + 2)..], environment, depth + 1);
                if (value[i] == '&' && value[i + 1] == '&' && split < 0) split = i;
            }
        }
        if (balance != 0) return null;
        if (outer) return Evaluate(value[1..^1], environment, depth + 1);
        if (split >= 0) return Evaluate(value[..split], environment, depth + 1) & Evaluate(value[(split + 2)..], environment, depth + 1);
        if (value[0] == '!') return !Evaluate(value[1..], environment, depth + 1);
        if (value.StartsWith("defined", StringComparison.Ordinal) && value.Length > 7 && (value[7] == '(' || char.IsWhiteSpace(value[7])))
        {
            var name = value[7..].Trim();
            if (name.Length >= 2 && name[0] == '(' && name[^1] == ')') name = name[1..^1].Trim();
            return environment.TryGetValue(name.ToString(), out var defined) ? defined.Defined : null;
        }
        if (Truth(value) is bool truth) return truth;
        return environment.TryGetValue(value.ToString(), out var symbol) ? symbol.Defined ? Truth(symbol.Value.AsSpan()) : false : null;
    }

    private static bool? Truth(ReadOnlySpan<char> value) => value switch
    {
        "true" or "True" => true,
        "false" or "False" => false,
        _ => long.TryParse(value, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out long scalar)
            ? scalar != 0 : null
    };

    private static Availability Combine(Availability parent, bool? truth, string condition)
    {
        if (parent.State == "excluded") return parent;
        string? joined = condition.Length == 0 ? parent.Condition : parent.State == "always" || parent.Condition == null
            ? condition : $"({parent.Condition}) && ({condition})";
        string state = parent.State == "unknown" ? "unknown" : truth == false ? "excluded" :
            truth == true && parent.State == "always" ? "always" : "conditional";
        return new(state, joined);
    }

    public Availability At(int start, int end)
    {
        int region = Containing(start, end);
        return region < 0 ? Always : regions[region].Value;
    }

    // Two independent #else directives have the same display label but different conditions.
    public bool Covers(AstGrep.SyntaxNode fact, AstGrep.SyntaxNode call)
    {
        int region = Containing(fact.Start, fact.End);
        if (region < 0 || regions[region].Value.State == "always") return true;
        return regions[region].Value.State != "excluded" && region == Containing(call.Start, call.End);
    }

    // Review candidates can describe a feasible combination without claiming
    // that one region always covers another. Sibling #if arms are exclusive.
    public bool CanCoexist(AstGrep.SyntaxNode first, AstGrep.SyntaxNode second)
    {
        int a = Containing(first.Start, first.End), b = Containing(second.Start, second.End);
        for (int left = a; left >= 0; left = regions[left].Parent)
            for (int right = b; right >= 0; right = regions[right].Parent)
                if (left != right && regions[left].BranchGroup == regions[right].BranchGroup) return false;
        return (a < 0 || regions[a].Value.State != "excluded") && (b < 0 || regions[b].Value.State != "excluded");
    }

    private int Containing(int start, int end)
    {
        int lo = 0, hi = regions.Count;
        while (lo < hi)
        {
            int mid = lo + (hi - lo) / 2;
            if (regions[mid].Start <= start) lo = mid + 1;
            else hi = mid;
        }
        for (int i = lo - 1; i >= 0; i = regions[i].Parent)
            if (end <= regions[i].End) return i;
        return -1;
    }
}
