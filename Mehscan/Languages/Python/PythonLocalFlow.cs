namespace Mehscan;

internal sealed partial class PythonDocument
{
    private Dictionary<(int Scope, string Name), List<int>>? repeatedAssignments;

    private void TrackFlowAssignment((int Scope, string Name) key, int site)
    {
        if (Kind(key.Scope) != "function_definition") return;
        if (Kind(site) != "assignment" || Kind(tree[site].Parent) != "expression_statement" ||
            Kind(Field(site, "right")) == "assignment")
        {
            repeatedAssignments?.Remove(key);
            return;
        }
        if (repeatedAssignments?.TryGetValue(key, out var previous) == true)
            previous.Add(site);
        else if (initializers.TryGetValue(key, out var first) && Kind(first.Site) == "assignment" &&
            Kind(Field(first.Site, "right")) != "assignment")
            (repeatedAssignments ??= [])[key] = [first.Site, site];
    }

    private int[] LocalValueInputs(int read)
    {
        int value = Initializer(read);
        if (value >= 0) return [value];
        int scope = scopes[read];
        if (repeatedAssignments?.GetValueOrDefault((scope, Text(read))) is not { Count: <= 16 } writes) return [];
        List<int> values = [];
        int budget = 24;
        for (int node = read; node > scope; node = tree[node].Parent)
        {
            int block = tree[node].Parent;
            if (Kind(block) != "block") continue;
            var reaching = CollectBlockWrites(block, node, writes, values, ref budget);
            if (reaching == ReachingWrites.Unknown) return [];
            if (reaching == ReachingWrites.Assigned) return [.. values.Distinct()];
            int owner = tree[block].Parent;
            if (owner != scope && Kind(owner) is not ("if_statement" or "elif_clause" or "else_clause")) return [];
        }
        return [.. values.Distinct()];
    }

    private enum ReachingWrites { Unknown, Assigned, FallsThrough }

    private ReachingWrites CollectBlockWrites(int block, int before, List<int> writes, List<int> values, ref int budget)
    {
        if (--budget < 0 || block < 0) return ReachingWrites.Unknown;
        int limit = before;
        for (int index = writes.Count - 1; index >= 0; index--)
        {
            int assignment = writes[index];
            if (assignment <= block) break;
            if (assignment >= limit) continue;
            int statement = assignment;
            while (tree[statement].Parent != block) statement = tree[statement].Parent;
            if (tree[statement].Next > limit) continue;
            if (tree[assignment].Parent == statement)
            {
                values.Add(Field(assignment, "right"));
                return ReachingWrites.Assigned;
            }
            if (Kind(statement) != "if_statement") return ReachingWrites.Unknown;

            bool missing = !HasElse(statement);
            foreach (int arm in IfBlocks(statement))
            {
                if (arm < 0) return ReachingWrites.Unknown;
                if (Children(arm).Any(statement => Kind(statement) is "return_statement" or "raise_statement")) continue;
                var reaching = CollectBlockWrites(arm, tree[arm].Next, writes, values, ref budget);
                if (reaching == ReachingWrites.Unknown) return reaching;
                missing |= reaching == ReachingWrites.FallsThrough;
            }
            if (!missing) return ReachingWrites.Assigned;
            limit = statement;
        }
        return ReachingWrites.FallsThrough;
    }

    private bool HasElse(int statement) => Children(statement).Any(child => Kind(child) == "else_clause");

    private IEnumerable<int> IfBlocks(int statement)
    {
        yield return Field(statement, "consequence");
        foreach (int child in Children(statement))
            if (Kind(child) == "elif_clause") yield return Field(child, "consequence");
            else if (Kind(child) == "else_clause") yield return Field(child, "body");
    }
}
