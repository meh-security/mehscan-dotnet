namespace Mehscan;

internal static class KotlinHoconModules
{
    private const string Modules = "ktor.application.modules";
    private enum Kind { Word, Quoted, Reference, Punctuation, Other }
    private readonly record struct Token(Kind Kind, int Start, int End);
    private sealed record Value(SourceMatch[]? Entries, string? Reference, Location Declaration, Location[] Includes);

    internal static (SourceMatch Entry, Location[] Dependencies)[] Read(SourceFile root, IReadOnlyDictionary<string, SourceFile> files)
    {
        var properties = new Dictionary<string, Value>(StringComparer.Ordinal);
        var visiting = new HashSet<string>(StringComparer.Ordinal);
        int count = 0;
        if (!Load(root, "", [], 0)) return [];
        var dependencies = new List<Location>();
        string key = Modules;
        var references = new HashSet<string>(StringComparer.Ordinal);
        while (references.Count < 8 && references.Add(key) && properties.TryGetValue(key, out var value))
        {
            dependencies.AddRange(value.Includes);
            if (value.Entries != null) return value.Entries.Select(entry => (entry, dependencies.Distinct().ToArray())).ToArray();
            if (value.Reference == null) break;
            dependencies.Add(value.Declaration);
            key = value.Reference;
        }
        return [];

        bool Load(SourceFile file, string prefix, Location[] includes, int depth)
        {
            if (depth >= 8 || count++ >= 16 || !visiting.Add(file.Relative)) return false;
            try
            {
                if (KotlinKtorConfiguration.ConfigText(file) is not {} data) return false;
                var parser = new Parser(data.Source, data.Text, properties, includes);
                return parser.Parse(prefix, (include, location, scope) =>
                {
                    if (!include.EndsWith(".conf", StringComparison.Ordinal) ||
                        include.Split('/').Any(p => p.Length == 0 || p is "." or ".." ||
                            p.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')))) return false;
                    int slash = file.Relative.LastIndexOf('/');
                    string path = file.Relative[..(slash + 1)] + include;
                    return files.TryGetValue(path, out var target) && Load(target, scope, [.. includes, location], depth + 1);
                });
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                return false;
            }
            finally { visiting.Remove(file.Relative); }
        }
    }

    private sealed class Parser(SourceText source, string text, Dictionary<string, Value> properties, Location[] includes)
    {
        private readonly Token[]? lexed = Lex(text);
        private Token[] Tokens => lexed!;
        private readonly bool ascii = System.Text.Ascii.IsValid(source.Bytes);
        private int index;
        private bool malformed;
        private bool End => index == Tokens.Length;
        private ReadOnlySpan<char> Text(Token t) => text.AsSpan(t.Start, t.End - t.Start);
        private bool At(string value) => !End && Text(Tokens[index]).SequenceEqual(value);
        private Location Locate(Token t) => ascii ? source.Locate(t.Start, t.End) : KotlinKtorConfiguration.CharacterLocation(source, text, t.Start, t.End);
        private bool Eat(string value)
        {
            if (!At(value)) return false;
            index++;
            return true;
        }

        internal bool Parse(string prefix, Func<string, Location, string, bool> include)
        {
            if (lexed == null) return false;
            bool wrapped = Eat("{");
            return Object(prefix, wrapped, include, 0) && End && !malformed;
        }

        private bool Object(string prefix, bool wrapped, Func<string, Location, string, bool> include, int depth)
        {
            if (depth >= 16) return false;
            while (!End)
            {
                if (Eat("}")) return wrapped;
                if (Eat(",")) continue;
                if (Eat("include"))
                {
                    if (!Include(prefix, include)) return false;
                    continue;
                }
                Token key = Tokens[index++];
                string name = ValueText(key);
                bool validKey = KotlinKtorConfiguration.PropertyPath(name) && (key.Kind != Kind.Quoted || !name.Contains('.'));
                string path = prefix + name;
                bool assigned = Eat("=") || Eat(":");
                if (Eat("{"))
                {
                    if (!validKey || !Object(path + ".", true, include, depth + 1)) return false;
                    properties.Remove(path);
                }
                else if (assigned)
                {
                    if (End || At("}")) return false;
                    Token start = Tokens[index++];
                    Value? value = Text(start).SequenceEqual("[") ? Array(start) :
                        start.Kind == Kind.Reference ? Reference(start) : null;
                    if (!End && !At("}") && !At(",") && SameLine(Tokens[index - 1], Tokens[index]) &&
                        !StartsField())
                    {
                        value = null;
                        // A concatenated expression stays unresolved and cannot expose inner tokens as keys.
                        while (!End && !At("}") && !At(",") && SameLine(Tokens[index - 1], Tokens[index]) && !StartsField())
                        {
                            if (Eat("[")) Array(Tokens[index - 1]);
                            else index++;
                        }
                    }
                    if (!validKey) continue;
                    string subtree = path + ".";
                    if (properties.Count > 4096) return false;
                    foreach (string old in properties.Keys.Where(k => k.StartsWith(subtree, StringComparison.Ordinal)).ToArray())
                        properties.Remove(old);
                    properties[path] = value ?? new(null, null, Locate(start), includes);
                }
                else if (Eat("+"))
                {
                    if (!Eat("=") || End) return false;
                    Token start = Tokens[index++];
                    if (Text(start).SequenceEqual("[")) Array(start);
                    if (validKey) properties[path] = new(null, null, Locate(start), includes);
                }
                else return false;
            }
            return !wrapped;
        }

        private bool Include(string prefix, Func<string, Location, string, bool> include)
        {
            bool required = Eat("required");
            if (required && !Eat("(")) return false;
            bool file = Eat("file");
            if (file && !Eat("(")) return false;
            if (End || Tokens[index].Kind != Kind.Quoted) return false;
            Token target = Tokens[index++];
            if (file && !Eat(")") || required && !Eat(")")) return false;
            return include(ValueText(target), Locate(target), prefix);
        }

        private Value? Array(Token start)
        {
            var entries = new List<SourceMatch>();
            bool valid = true, needsSeparator = false;
            int depth = 1;
            while (!End)
            {
                Token next = Tokens[index++];
                var value = Text(next);
                if (value.SequenceEqual("[")) { depth++; valid = false; continue; }
                if (value.SequenceEqual("]"))
                {
                    if (--depth == 0) return valid ? new([.. entries], null, Locate(start), includes) : null;
                    continue;
                }
                if (value.SequenceEqual(",")) { needsSeparator = false; continue; }
                if (!valid) continue;
                if (value.SequenceEqual("{") || value.SequenceEqual("}") || next.Kind is not (Kind.Word or Kind.Quoted) ||
                    needsSeparator && SameLine(Tokens[index - 2], next) || entries.Count >= 32) { valid = false; continue; }
                string name = ValueText(next);
                if (!KotlinKtorConfiguration.ModuleName(name)) { valid = false; continue; }
                entries.Add(new(name, Locate(next)));
                needsSeparator = true;
            }
            malformed = true;
            return null;
        }

        private Value? Reference(Token token)
        {
            var reference = Text(token)[2..^1].Trim().ToString();
            return KotlinKtorConfiguration.PropertyPath(reference) ? new(null, reference, Locate(token), includes) : null;
        }

        private bool StartsField() => index + 1 < Tokens.Length && Tokens[index].Kind is (Kind.Word or Kind.Quoted) &&
            Text(Tokens[index + 1]) is "=" or ":" or "{";
        private bool SameLine(Token prior, Token next) => text.AsSpan(prior.End, next.Start - prior.End).IndexOfAny('\r', '\n') < 0;
        private string ValueText(Token token) => token.Kind == Kind.Quoted ? Text(token)[1..^1].ToString() : Text(token).ToString();
    }

    private static Token[]? Lex(string text)
    {
        var result = new List<Token>();
        int i = 0;
        while (i < text.Length)
        {
            if (char.IsWhiteSpace(text[i])) { i++; continue; }
            int start = i;
            char c = text[i++];
            Kind kind;
            if (c == '#' || c == '/' && i < text.Length && text[i] == '/')
            {
                while (i < text.Length && text[i] is not ('\r' or '\n')) i++;
                continue;
            }
            if (c == '"')
            {
                if (text.AsSpan(start).StartsWith("\"\"\"", StringComparison.Ordinal))
                {
                    int end = text.IndexOf("\"\"\"", start + 3, StringComparison.Ordinal);
                    if (end < 0) return null;
                    i = end + 3;
                    kind = Kind.Other;
                }
                else
                {
                    kind = Kind.Quoted;
                    bool closed = false;
                    while (i < text.Length && text[i] is not ('\r' or '\n'))
                    {
                        if (text[i++] == '"') { closed = true; break; }
                        if (text[i - 1] == '\\' && i < text.Length) { i++; kind = Kind.Other; }
                    }
                    if (!closed) return null;
                }
            }
            else if (c == '$' && i < text.Length && text[i] == '{')
            {
                int end = text.IndexOf('}', i);
                if (end < 0) return null;
                i = end + 1;
                kind = Kind.Reference;
            }
            else if (Word(c))
            {
                while (i < text.Length && Word(text[i])) i++;
                kind = Kind.Word;
            }
            else kind = Kind.Punctuation;
            result.Add(new(kind, start, i));
        }
        return [.. result];

        static bool Word(char c) => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.';
    }
}
