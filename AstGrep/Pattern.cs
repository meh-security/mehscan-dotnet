// Adapted from ast-grep 0.45.1. See AstGrep/LICENSE (MIT).
using System.Buffers;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;

namespace AstGrep;

public readonly record struct CaptureRange(int Start, int End);

public sealed partial class Pattern
{
    private static readonly SearchValues<char> VariableCharacters = SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789");
    private sealed record Element(ushort Kind, bool Named, byte[]? Literal, Element[] Children, int Dollars, int Slot);
    private readonly Element root;
    private readonly ushort[] rootKinds;
    private readonly Dictionary<string, int> slots = new(StringComparer.Ordinal);
    private readonly Language language;
    private byte[] requiredText = [];
    public bool CanOccurIn(ReadOnlySpan<byte> source) => source.IndexOf(requiredText) >= 0;
    internal Language Language => language;
    public ushort? RootKind { get; }
    public IReadOnlyDictionary<string, int> Variables => slots;

    [GeneratedRegex(@"\$+(?=[A-Z_])|(?<!\$)[$][$][$](?!\$)", RegexOptions.CultureInvariant)]
    private static partial Regex MetaPrefix();

    public Pattern(Language language, string pattern, string? selector = null)
    {
        this.language = language;
        string prefix = language switch
        {
            Language.Java or Language.Javascript or Language.Typescript or Language.Tsx => "$",
            Language.C or Language.Cpp => "𐀀",
            _ => "µ"
        };
        string prepared = prefix == "$" ? pattern : MetaPrefix().Replace(pattern,
            m => string.Concat(Enumerable.Repeat(prefix, m.Length)));
        var tree = new SyntaxTree(language, Encoding.UTF8.GetBytes(prepared));
        int index = 0;
        if (selector != null)
        {
            while (index < tree.Count && tree.KindName(index) != selector) index++;
            if (index == tree.Count) throw new ArgumentException($"Selector '{selector}' is absent from its context");
        }
        else
        {
            while (index + 1 < tree[index].Next)
            {
                int second = tree[index + 1].Next;
                if (second < tree[index].Next && !(tree[second].Next == tree[index].Next &&
                    (tree[second].Missing || tree.KindName(second).Length == 0))) break;
                index++;
            }
            if (index == 0) throw new ArgumentException("A structural pattern must contain one syntax node");
        }
        root = Compile(tree, index, prefix, Encoding.UTF8.GetBytes(prefix)[0]);
        RootKind = selector != null || root.Dollars == 0 && root.Kind != ushort.MaxValue ? root.Kind : null;
        rootKinds = RootKind is { } kind ? [kind] : [];
        if (root.Dollars == 3) throw new ArgumentException("An ellipsis must appear inside a larger pattern");
    }

    private Element Compile(SyntaxTree tree, int index, string prefix, byte firstByte)
    {
        RuntimeHelpers.EnsureSufficientExecutionStack();
        var node = tree[index];
        var bytes = tree.Text(index);
        int dollars = 0, slot = -1;
        if (!bytes.IsEmpty && bytes[0] == firstByte)
        {
            var name = Encoding.UTF8.GetString(bytes).AsSpan();
            while (name.StartsWith(prefix, StringComparison.Ordinal))
            {
                dollars++;
                name = name[prefix.Length..];
            }
            if (dollars > 3 || name.ContainsAnyExcept(VariableCharacters) ||
                (dollars < 3 && (name.IsEmpty || char.IsAsciiDigit(name[0]))))
                dollars = 0;
            if (dollars > 0 && !name.IsEmpty && name[0] != '_')
            {
                var key = (dollars == 3 ? "$$$" : "") + name.ToString();
                if (!slots.TryGetValue(key, out slot)) slots.Add(key, slot = slots.Count);
            }
        }
        Element[] children = [];
        if (dollars == 0 && index + 1 < node.Next)
        {
            var elements = new List<Element>();
            for (int i = index + 1; i < node.Next; i = tree[i].Next)
                if (!tree[i].Missing) elements.Add(Compile(tree, i, prefix, firstByte));
            children = elements.ToArray();
        }
        byte[]? literal = dollars == 0 && index + 1 == node.Next ? bytes.ToArray() : null;
        if (node.Named && literal != null && literal.Length > requiredText.Length) requiredText = literal;
        return new(node.Kind, node.Named, literal, children, dollars, slot);
    }

    public Matcher ForTree(SyntaxTree tree)
    {
        if (tree.Language != language) throw new ArgumentException("Source and pattern languages must match");
        return new(this, tree);
    }

    public sealed class Matcher
    {
        private readonly SyntaxTree tree;
        private readonly Pattern pattern;
        private readonly record struct Binding(int First, int End, bool Bound);
        private readonly Binding[] bindings;
        private readonly List<(int Slot, Binding Previous)> changed = [];

        internal Matcher(Pattern pattern, SyntaxTree tree)
        {
            this.tree = tree;
            this.pattern = pattern;
            bindings = new Binding[pattern.slots.Count];
        }

        /// <summary>Matching node indices in document order. Captures belong to the current match.</summary>
        public IEnumerable<int> FindAll(Predicate<int>? include = null)
        {
            if (!pattern.CanOccurIn(tree.Source)) yield break;
            var kinds = pattern.rootKinds;
            for (int n = tree.NextCandidate(0, kinds); n < tree.Count; n = tree.NextCandidate(n + 1, kinds))
                if ((include == null || include(n)) && Matches(n)) yield return n;
        }

        public bool Matches(int index)
        {
            Rollback(0);
            bool matches = (pattern.RootKind == null || pattern.RootKind == tree[index].Kind) && Match(pattern.root, index);
            if (!matches) Rollback(0);
            return matches;
        }

        public CaptureRange? Capture(string variable) => CaptureRangeFor(variable, firstOnly: false);

        // Rule evidence binds a variadic operand to its first matched node.
        public CaptureRange? CaptureFirst(string variable) => CaptureRangeFor(variable, firstOnly: true);

        public int? CaptureFirstNode(string variable) => Captured(variable)?.First;

        private Binding? Captured(string variable)
        {
            if (!pattern.slots.TryGetValue(variable, out var slot) &&
                !pattern.slots.TryGetValue("$$$" + variable, out slot)) return null;
            var binding = bindings[slot];
            return binding.Bound && binding.First != binding.End ? binding : null;
        }

        private CaptureRange? CaptureRangeFor(string variable, bool firstOnly)
        {
            if (Captured(variable) is not { First: var first, End: var end }) return null;
            int last = first;
            if (!firstOnly)
                while (tree[last].Next < end) last = tree[last].Next;
            return new(tree[first].Start, tree[last].End);
        }

        private bool Match(Element goal, int index)
        {
            var node = tree[index];
            if (goal.Dollars != 0)
                return (goal.Dollars != 1 || node.Named) && Bind(goal.Slot, index, node.Next, false);
            if (goal.Kind != node.Kind && goal.Kind != ushort.MaxValue) return false;
            if (goal.Literal is {} literal) return !goal.Named || tree.Text(index).SequenceEqual(literal);
            RuntimeHelpers.EnsureSufficientExecutionStack();
            return Children(goal.Children, index + 1, node.Next);
        }

        private bool Children(Element[] goals, int candidate, int end)
        {
            if (candidate == end) return false;
            for (int i = 0; i < goals.Length; i++)
            {
                var goal = goals[i];
                if (goal.Dollars == 3)
                {
                    int first = candidate, skipped = 0;
                    while (i + 1 < goals.Length && goals[i + 1] is { Named: false, Literal: not null })
                    {
                        i++;
                        skipped++;
                    }
                    if (i + 1 == goals.Length) candidate = end;
                    else if (goals[i + 1].Dollars == 3)
                    {
                        // Consecutive ellipses need a sibling for the next ellipsis to inspect.
                        if (candidate == end) return false;
                        candidate = tree[candidate].Next;
                        if (candidate == end) return false;
                    }
                    else
                    {
                        while (candidate < end)
                        {
                            int checkpoint = changed.Count;
                            bool matches = !(tree[candidate].Extra && goals[i + 1].Dollars != 0) && Match(goals[i + 1], candidate);
                            Rollback(checkpoint);
                            if (matches) break;
                            candidate = tree[candidate].Next;
                        }
                        if (candidate == end) return false;
                    }
                    if (goal.Slot >= 0)
                    {
                        int captureEnd = candidate;
                        if (skipped > 0)
                        {
                            int lead = first;
                            for (int j = 0; j < skipped && lead < candidate; j++) lead = tree[lead].Next;
                            captureEnd = first;
                            while (lead < candidate) { lead = tree[lead].Next; captureEnd = tree[captureEnd].Next; }
                        }
                        if (!Bind(goal.Slot, first, captureEnd, true)) return false;
                    }
                    continue;
                }
                while (true)
                {
                    if (candidate >= end) return false;
                    var node = tree[candidate];
                    int checkpoint = changed.Count;
                    bool matches = !(node.Extra && goal.Dollars != 0) && Match(goal, candidate);
                    candidate = node.Next;
                    if (matches) break;
                    Rollback(checkpoint);
                    if (!(goal.Literal != null && (!node.Named || node.Extra) || goal.Dollars != 0 && node.Extra)) return false;
                }
            }
            return true;
        }

        private bool Bind(int slot, int first, int end, bool multiple)
        {
            if (slot < 0) return true;
            var previous = bindings[slot];
            if (previous.Bound && !(multiple ? EqualSequence(previous, first, end) : Equal(previous.First, first)))
                return false;
            changed.Add((slot, previous));
            bindings[slot] = new(first, end, true);
            return true;
        }

        private bool EqualSequence(Binding previous, int right, int end)
        {
            int left = previous.First;
            while (true)
            {
                while (left < previous.End && !tree[left].Named) left = tree[left].Next;
                while (right < end && !tree[right].Named) right = tree[right].Next;
                if (left == previous.End || right == end) return left == previous.End && right == end;
                if (!Equal(left, right)) return false;
                left = tree[left].Next;
                right = tree[right].Next;
            }
        }

        private bool Equal(int left, int right)
        {
            if (left == right) return true;
            int leftEnd = tree[left].Next, rightEnd = tree[right].Next;
            while (left < leftEnd && right < rightEnd)
            {
                var a = tree[left];
                var b = tree[right];
                var (aChildren, aNamed) = ChildCounts(left);
                var (bChildren, bNamed) = ChildCounts(right);
                if (aNamed == 0 || bNamed == 0)
                {
                    if (!tree.Text(left).SequenceEqual(tree.Text(right))) return false;
                    left = a.Next;
                    right = b.Next;
                }
                else
                {
                    if (a.Kind != b.Kind || aChildren != bChildren) return false;
                    left++;
                    right++;
                }
            }
            return left == leftEnd && right == rightEnd;
        }

        private (int Total, int Named) ChildCounts(int index)
        {
            int total = 0, named = 0;
            for (int i = index + 1; i < tree[index].Next; i = tree[i].Next)
            {
                total++;
                if (tree[i].Named) named++;
            }
            return (total, named);
        }

        private void Rollback(int count)
        {
            if (changed.Count == count) return;
            for (int i = changed.Count - 1; i >= count; i--)
            {
                var (slot, previous) = changed[i];
                bindings[slot] = previous;
            }
            changed.RemoveRange(count, changed.Count - count);
        }
    }
}
