namespace Mehscan;

internal sealed partial class RustDocument
{
    private Availability? fileAvailability;
    internal void SetFileAvailability(Availability? value) => fileAvailability = value;
    internal Availability AvailabilityAt(int node) => Available(node);
    private static readonly Availability Always = new("always");

    private void IndexAttributes()
    {
        for (int n = 1; n < tree.Count; n++)
        {
            string kind = Kind(n);
            if (kind is not ("attribute_item" or "inner_attribute_item")) continue;
            int attribute = Children(n).FirstOrDefault(-1);
            int args = Field(attribute, "arguments");
            string name = Text(Children(attribute).FirstOrDefault(-1));
            int target = kind == "inner_attribute_item" ? Parent(n) : AttributeTarget(n);
            if (target < 0) continue;
            IndexFrameworkAttributes(target, attribute, name, args);
            if (name == "cfg" && args >= 0)
            {
                string condition = Text(args);
                if (condition.Length < 2) continue;
                condition = condition[1..^1].Trim();
                bool? enabled = EvaluateCfg(condition, 0);
                if (enabled == true) continue;
                Merge(target, new(enabled == false ? "excluded" : "conditional", condition));
            }
            else if (!includeTests && name is "test" or "bench" or "tokio::test" or "async_std::test" or "actix_web::test")
                Merge(target, new("excluded", name));
        }
    }

    private int AttributeTarget(int node)
    {
        int parent = Parent(node);
        for (int n = tree[node].Next; n < tree[parent].Next; n = tree[n].Next)
            if (tree[n].Named && !tree[n].Extra && Kind(n) is not ("attribute_item" or "inner_attribute_item")) return n;
        return -1;
    }

    private void Merge(int target, Availability next)
    {
        if (!availability.TryGetValue(target, out var prior)) availability[target] = next;
        else availability[target] = new(prior.State == "excluded" || next.State == "excluded" ? "excluded" : "conditional",
            $"all({prior.Condition}, {next.Condition})");
    }

    private Availability Available(int n)
    {
        if (availability.Count == 0) return fileAvailability ?? Always;
        Availability? result = null;
        for (int i = n; i >= 0; i = Parent(i))
        {
            if (!availability.TryGetValue(i, out var value)) continue;
            if (value.State == "excluded") return value;
            result = result == null ? value : new("conditional", $"all({value.Condition}, {result.Condition})");
        }
        if (fileAvailability is {} file)
        {
            if (result == null || file.State == "excluded") return file;
            if (result != file) return new("conditional", $"all({file.Condition}, {result.Condition})");
        }
        return result ?? Always;
    }

    private bool? EvaluateCfg(ReadOnlySpan<char> text, int depth)
    {
        text = text.Trim();
        if (text.SequenceEqual("test")) return includeTests ? null : false;
        if (text.SequenceEqual("true")) return true;
        if (text.SequenceEqual("false")) return false;
        int open = text.IndexOf('(');
        if (depth >= BindingDepth || open < 0 || !text.EndsWith(")", StringComparison.Ordinal)) return null;
        var op = text[..open].Trim();
        bool all = op.SequenceEqual("all");
        bool any = op.SequenceEqual("any");
        bool not = op.SequenceEqual("not");
        if (!all && !any && !not) return null;
        bool? value = all;
        int start = open + 1, balance = 0, count = 0;
        bool quoted = false, escaped = false;
        for (int i = start; i < text.Length; i++)
        {
            char c = text[i];
            if (quoted)
            {
                if (escaped) escaped = false;
                else if (c == '\\') escaped = true;
                else if (c == '"') quoted = false;
                continue;
            }
            if (c == '"') { quoted = true; continue; }
            if (c == '(') balance++;
            else if (c == ')' && i != text.Length - 1) balance--;
            if (balance != 0 || c != ',' && i != text.Length - 1) continue;

            var part = text[start..i].Trim();
            start = i + 1;
            if (part.IsEmpty) continue;
            count++;
            bool? truth = EvaluateCfg(part, depth + 1);
            value = not ? !truth : all ? value & truth : value | truth;
        }
        return quoted || balance != 0 || not && count != 1 ? null : value;
    }

    internal bool HasParseErrors()
    {
        if (!tree[0].HasError) return false;
        for (int n = 1; n < tree.Count; n++)
            if ((tree[n].Missing || tree[n].Kind == ushort.MaxValue) && Available(n).State != "excluded") return true;
        return false;
    }
}
