namespace AstGrep;

/// <summary>A reusable dispatch table for structural patterns and their caller-supplied values.</summary>
public sealed class PatternSet<T>
{
    private readonly T[] items;
    private readonly Pattern[] patterns;
    private sealed record Group(int[] Slots, ushort[] Kinds);
    private readonly Dictionary<ushort, Group> byKind;
    private readonly ushort[] kinds;
    public IReadOnlyList<T> Items { get; }
    public int Count => items.Length;

    public PatternSet(IEnumerable<T> items, Func<T, Pattern> pattern)
    {
        this.items = items.ToArray();
        Items = Array.AsReadOnly(this.items);
        patterns = Array.ConvertAll(this.items, item => pattern(item));
        if (patterns.Length > 0 && patterns.Any(p => p.Language != patterns[0].Language))
            throw new ArgumentException("Patterns in a set must share a language", nameof(items));

        byKind = Enumerable.Range(0, Count).GroupBy(i => patterns[i].RootKind ?? ushort.MaxValue)
            .ToDictionary(group => group.Key, group => new Group(group.ToArray(),
                group.Key == ushort.MaxValue ? [] : [group.Key]));
        kinds = byKind.Count <= 3 && !byKind.ContainsKey(ushort.MaxValue) ? [.. byKind.Keys] : [];
    }

    public Search ForTree(SyntaxTree tree, Predicate<T>? include = null) => new(this, tree, include);

    public sealed class Search
    {
        private readonly PatternSet<T> set;
        private readonly SyntaxTree tree;
        private readonly bool[] eligible;
        private readonly Group? onlyGroup;
        public int ActivePatternCount { get; }
        public int ConsideredPatternCount { get; }

        internal Search(PatternSet<T> set, SyntaxTree tree, Predicate<T>? include)
        {
            this.set = set;
            this.tree = tree;
            if (set.Count != 0 && set.patterns[0].Language != tree.Language)
                throw new ArgumentException("Source and pattern languages must match", nameof(tree));
            eligible = new bool[set.Count];
            int activeGroups = 0;
            foreach (var group in set.byKind.Values)
            {
                bool active = false;
                foreach (int slot in group.Slots)
                {
                    if (include != null && !include(set.items[slot])) continue;
                    ConsideredPatternCount++;
                    if (!set.patterns[slot].CanOccurIn(tree.Source)) continue;
                    eligible[slot] = active = true;
                    ActivePatternCount++;
                }
                if (active)
                {
                    activeGroups++;
                    onlyGroup = activeGroups == 1 ? group : null;
                }
            }
        }

        /// <summary>Matches in document order, then pattern order within the root kind.
        /// Read a matcher's captures before advancing the enumerator.</summary>
        public IEnumerable<(T Value, int Node, Pattern.Matcher Matcher)> FindAll()
        {
            if (ActivePatternCount == 0) yield break;
            var matchers = new Pattern.Matcher?[set.Count];
            for (int i = 0; i < matchers.Length; i++)
                if (eligible[i]) matchers[i] = set.patterns[i].ForTree(tree);

            set.byKind.TryGetValue(ushort.MaxValue, out var wildcards);
            var kinds = onlyGroup?.Kinds ?? set.kinds;
            for (int n = tree.NextCandidate(0, kinds); n < tree.Count; n = tree.NextCandidate(n + 1, kinds))
            {
                ushort kind = tree[n].Kind;
                var group = onlyGroup;
                if (group != null || set.byKind.TryGetValue(kind, out group))
                    foreach (int slot in group.Slots)
                        if (matchers[slot] is { } matcher && matcher.Matches(n))
                            yield return (set.items[slot], n, matcher);
                if (onlyGroup == null && kind != ushort.MaxValue && wildcards != null)
                    foreach (int slot in wildcards.Slots)
                        if (matchers[slot] is { } matcher && matcher.Matches(n))
                            yield return (set.items[slot], n, matcher);
            }
        }
    }
}
