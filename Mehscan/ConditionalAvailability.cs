using System.Text;

namespace Mehscan;

internal sealed record Availability(string State, string? Condition = null);

// Evaluate literal preprocessor conditions. Unspecified build symbols remain conditional.
internal sealed class ConditionalAvailability
{
    private static readonly Availability Always = new("always");
    private sealed class Region(int start, int end, int parent, Availability value)
    {
        public readonly int Start = start;
        public int End = end;
        public readonly int Parent = parent;
        public Availability Value = value;
    }
    private readonly List<Region> regions = [];

    public ConditionalAvailability(byte[] source)
    {
        Stack<(int Region, bool? Covered)> stack = [];
        for (int start = 0; start < source.Length;)
        {
            int newline = source.AsSpan(start).IndexOf((byte)'\n');
            int end = newline < 0 ? source.Length : start + newline + 1;
            var bytes = source.AsSpan(start, end - start);
            int at = 0;
            while (at < bytes.Length && bytes[at] is (byte)' ' or (byte)'\t' or (byte)'\r' or 11 or 12) at++;
            if (at < bytes.Length && bytes[at] == '#') Directive(Encoding.UTF8.GetString(bytes[(at + 1)..]).Trim(), start, end);
            start = end;
        }
        foreach (var (region, _) in stack) regions[region].Value = regions[region].Value with { State = "unknown" };

        void Directive(string text, int start, int end)
        {
            int split = 0;
            while (split < text.Length && !char.IsWhiteSpace(text[split])) split++;
            string name = text[..split], expression = text[split..].Trim();
            bool? truth, covered;
            switch (name)
            {
                case "if": case "ifdef": case "ifndef":
                    truth = name == "if" ? Evaluate(expression) : null;
                    covered = truth;
                    break;
                case "elif": case "else": case "endif":
                    if (!stack.TryPop(out var previous)) return;
                    regions[previous.Region].End = start;
                    if (name == "endif") return;
                    bool? next = name == "else" ? true : Evaluate(expression);
                    truth = !previous.Covered & next;
                    covered = previous.Covered | next;
                    if (name == "else") expression = "else";
                    break;
                default: return;
            }
            int parent = stack.TryPeek(out var frame) ? frame.Region : -1;
            var value = Combine(parent < 0 ? Always : regions[parent].Value, truth, expression);
            stack.Push((regions.Count, covered));
            regions.Add(new(end, source.Length, parent, value));
        }
    }

    private static bool? Evaluate(ReadOnlySpan<char> value)
    {
        bool negate = false;
        while (true)
        {
            value = value.Trim();
            if (value.Length >= 2 && value[0] == '(' && value[^1] == ')') value = value[1..^1];
            else if (value.StartsWith("!", StringComparison.Ordinal)) { negate = !negate; value = value[1..]; }
            else break;
        }
        return value switch { "true" or "True" or "1" => !negate, "false" or "False" or "0" => negate, _ => null };
    }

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
