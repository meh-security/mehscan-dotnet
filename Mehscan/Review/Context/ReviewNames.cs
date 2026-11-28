using System.Collections.Frozen;
using System.Text;
using System.Text.RegularExpressions;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class ReviewNameIndex
    {
        private static readonly FrozenSet<string> Ignored = ("any app async await body boolean break case catch class const continue data default delete else export false finally for from function get if import interface let new null number object private public query req request res response return set static string switch this throw true try type undefined var void while").Split(' ').ToFrozenSet(StringComparer.OrdinalIgnoreCase);
        private static readonly string[] PolicyNames = ["allowlist", "redirectallowed", "sanitize", "validate", "encode", "escape", "encrypt", "parsexml", "automodels"];
        private static readonly string[] SensitiveNames = ["password", "passwd", "secret", "token", "credential", "privatekey", "private_key", "apikey", "api_key"];
        private static readonly string[] PriorityNames = ["challenge", "allow", "redirect", "sanitize", "validate", "verify", "hash", "parse"];
        private static readonly string[] Modifiers = ["public ", "private ", "protected ", "internal "];
        private static readonly string[] ControlWords = ["if", "for", "while", "switch", "catch", "return", "throw", "new"];
        [GeneratedRegex(@"[A-Za-z_$][A-Za-z0-9_$]*", RegexOptions.CultureInvariant)]
        private static partial Regex Names();
        private static IEnumerable<string> QuotedValues(string text)
        {
            foreach (char quote in new[] { '\'', '"' })
            {
                int offset = 0;
                while (text.IndexOf(quote, offset) is int open && open >= 0)
                {
                    int close = text.IndexOf(quote, open + 1);
                    if (close < 0) break;
                    yield return text[(open + 1)..close];
                    offset = close + 1;
                }
            }
        }
        private static bool Helpful(string token) => token.Length is >= 3 and <= 96 && !Ignored.Contains(token);
        private static bool Sensitive(string name) => name is not ("password" or "passwd" or "secret" or "token" or "credential" or "apikey" or "key") && SensitiveNames.Any(name.Contains);
        internal static bool IsReviewMember(string name, bool called) => Helpful(name) && (called || Sensitive(name.ToLowerInvariant()) || Priority(name) > 1);
        internal static int Priority(string name)
        {
            string lower = name.ToLowerInvariant();
            return Sensitive(lower) ? 4 : PriorityNames.Any(lower.Contains) ? 3 : lower.Contains("model") || lower.Contains("coupon") ? 2 : 1;
        }
        private static string? Declaration(string line)
        {
            string s = line.TrimStart();
            if (s.Length == 0 || s.StartsWith("//") || s.StartsWith("/*") || s[0] is '*' or '#') return null;
            if (s.StartsWith("this.", StringComparison.Ordinal) && s.IndexOf('=') is > 5 and var assign)
            {
                string member = s[5..assign].Trim();
                var value = s.AsSpan(assign + 1).TrimStart();
                if (Helpful(member) && member.All(c => char.IsAsciiLetterOrDigit(c) || c == '_') &&
                    (value.StartsWith("(") || value.StartsWith("function"))) return member;
            }
            var matches = Names().Matches(s);
            for (int i = 0; i + 1 < matches.Count; i++)
                if (matches[i].Value is "class" or "const" or "var" or "let" or "function")
                    return Helpful(matches[i + 1].Value) ? matches[i + 1].Value : null;
            int paren = s.IndexOf('(');
            if (paren <= 0) return null;
            bool modifier = Modifiers.Any(m => s.StartsWith(m, StringComparison.Ordinal));
            string prefix = s[..paren].TrimEnd();
            if (prefix.Contains('=') || !modifier && (s.Contains('=') || s.TrimEnd().EndsWith(';') || ControlWords.Any(c => s.StartsWith(c + " ", StringComparison.Ordinal)))) return null;
            var words = Names().Matches(prefix);
            return words.Count > 0 && (modifier || words[^1].Index > 0) && Helpful(words[^1].Value) ? words[^1].Value : null;
        }
        private static bool DeclaredHere(string line, string name)
        {
            string s = line.TrimStart();
            if (s.StartsWith("this." + name, StringComparison.Ordinal))
                return s.AsSpan(5 + name.Length).TrimStart().StartsWith("=");
            foreach (Match token in Names().Matches(s))
            {
                if (token.Value != name || token.Index == 0) continue;
                string prefix = s[..token.Index];
                if (!char.IsWhiteSpace(prefix[^1]) && prefix[^1] is not ('&' or '*')) continue;
                if (prefix.TrimEnd().EndsWith('.') || prefix.TrimEnd().EndsWith(':')) continue;
                if (prefix.Any(c => !char.IsAsciiLetterOrDigit(c) && !char.IsWhiteSpace(c) && !"_$.:<>[],?&*".Contains(c))) continue;
                if (prefix.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Any(s => s is "return" or "throw" or "await" or "new" or "yield" or "if" or "else" or "case")) continue;
                return true;
            }
            return false;
        }
        private static void References(string source, HashSet<string> names, bool calls = true, bool policy = false, bool boundary = false)
        {
            foreach (string line in SourceLines(source))
            {
                string s = line.TrimStart();
                bool callable = s.Contains("function ", StringComparison.Ordinal) ||
                    (s.StartsWith("const ", StringComparison.Ordinal) || s.StartsWith("let ", StringComparison.Ordinal)) &&
                        (s.Contains("=>") || s.Contains("function", StringComparison.Ordinal)) ||
                    Modifiers.Any(m => s.StartsWith(m, StringComparison.Ordinal)) && s.Contains('(') && s.Contains('{') ||
                    s.StartsWith("var ", StringComparison.Ordinal) && s.Contains("=>");
                string? declared = callable ? Declaration(line) : null;
                foreach (Match match in Names().Matches(line))
                {
                    string word = match.Value;
                    if (!Helpful(word)) continue;
                    if (declared == word) { declared = null; continue; }
                    string lower = word.ToLowerInvariant();
                    var before = line.AsSpan(0, match.Index).TrimEnd();
                    var after = line.AsSpan(match.Index + match.Length).TrimStart();
                    bool qualified = false;
                    if (after.StartsWith("."))
                        foreach (char c in after[1..])
                        {
                            if (char.IsWhiteSpace(c) || c is ';' or ',' or ')' or ']' or '}') break;
                            if (c == '(') { qualified = true; break; }
                        }
                    bool model = lower == "automodels" || lower.EndsWith("model", StringComparison.Ordinal) ||
                        lower != "challenge" && lower.EndsWith("challenge", StringComparison.Ordinal) || lower.Contains("allowlist") || lower.Contains("redirect");
                    if (calls && !before.EndsWith("@") && (after.StartsWith("(") || qualified || Sensitive(lower) || model) ||
                        policy && PolicyNames.Any(lower.Contains) || boundary && char.IsAsciiLetterUpper(word[0]) &&
                        (lower.EndsWith("service", StringComparison.Ordinal) || lower.EndsWith("client", StringComparison.Ordinal) || lower.EndsWith("repository", StringComparison.Ordinal)))
                        names.Add(word);
                }
            }
        }
        internal static string Redact(string name, string excerpt)
        {
            if (!Sensitive(name.ToLowerInvariant())) return excerpt;
            string lower = excerpt.ToLowerInvariant();
            if (new[] { "@value", "process.env", "system.getenv", "getenvironmentvariable", "os.getenv", "os.environ", "configuration[", "config.", "config[", "configuration.", "settings.", "settings[" }.Any(lower.Contains))
                return $"Definition for {name} reads configuration or environment state; security-sensitive value redacted.";
            if (lower.Contains("begin rsa private key") || lower.Contains("begin private key"))
                return $"Definition for {name} contains a source-embedded private-key literal; value redacted.";
            var result = new StringBuilder(); char quote = '\0'; bool escaped = false;
            foreach (char c in excerpt)
            {
                if (quote != '\0')
                {
                    if (escaped) { escaped = false; continue; }
                    if (c == '\\') { escaped = true; continue; }
                    if (c != quote) continue;
                    result.Append("<redacted>").Append(c); quote = '\0'; continue;
                }
                if (c is '\'' or '"' or '`') quote = c;
                result.Append(c);
            }
            if (quote != '\0') result.Append("<redacted>");
            return result.ToString();
        }
    }
}
