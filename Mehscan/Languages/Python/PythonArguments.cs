namespace Mehscan;

internal sealed partial class PythonDocument
{
    private sealed class PythonArguments
    {
        private readonly PythonDocument document;
        private readonly List<int> positional = [];
        private readonly Dictionary<string, int> keywords = new(StringComparer.Ordinal);
        private readonly bool unpackedKeywords;
        private readonly bool unpackedPositionals;

        internal PythonArguments(PythonDocument document, int list)
        {
            this.document = document;
            foreach (int argument in document.Children(list))
            {
                switch (document.Kind(argument))
                {
                    case "keyword_argument":
                        string name = document.Name(argument, "name");
                        if (!keywords.TryAdd(name, document.Field(argument, "value"))) keywords[name] = -1;
                        break;
                    case "list_splat":
                        unpackedPositionals = true;
                        break;
                    case "dictionary_splat":
                        unpackedKeywords = true;
                        break;
                    default:
                        if (!unpackedPositionals) positional.Add(argument);
                        break;
                }
            }
        }

        internal bool FixedPositionalCount => !unpackedPositionals;
        internal int PositionalCount => positional.Count;
        internal IEnumerable<string> KeywordNames => keywords.Keys;
        internal bool OpaqueKeywords => unpackedKeywords;
        internal bool HasKeyword(string name) => keywords.ContainsKey(name);

        internal int Operand(int index, string? keyword)
        {
            if ((uint)index >= positional.Count) return keyword == null ? -1 : Keyword(keyword);
            return keyword != null && keywords.ContainsKey(keyword) ? -1 : positional[index];
        }

        internal int Keyword(string name) => unpackedKeywords ? -1 : keywords.GetValueOrDefault(name, -1);

        internal bool MatchesRequirements(string[] tags)
        {
            const string prefix = "requires-python-keyword:";
            foreach (string tag in tags)
            {
                if (!tag.StartsWith(prefix, StringComparison.Ordinal)) continue;
                var requirement = tag.AsSpan(prefix.Length);
                int separator = requirement.IndexOf('=');
                if (separator < 0 || !requirement[(separator + 1)..].SequenceEqual(document.Kind(Keyword(requirement[..separator].ToString()))))
                    return false;
            }
            return true;
        }
    }
}
