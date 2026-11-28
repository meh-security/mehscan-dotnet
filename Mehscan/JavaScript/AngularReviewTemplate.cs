using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private sealed record AngularBinding(SourceMatch Match, string Tag, string Property, string Expression)
        {
            internal bool Output => IsOutput(Property);
            internal static bool IsOutput(string property) => property.ToLowerInvariant() is "innerhtml" or "srcdoc" or "href" or "src" or "attr.href" or "attr.src" or
                "style" or "style.background-image" or "textcontent" or "innertext" or "text";
            internal IEnumerable<string> Pipes => AngularExpressionTokens().Matches(Expression).Where(m => m.Groups["pipe"].Success).Select(m => m.Groups["pipe"].Value);
        }
        private sealed record AngularTemplate(List<AngularBinding> Bindings, List<(SourceMatch Match, string Name, string Expression)> Aliases, AngularProof? Producer);
        private readonly Dictionary<AngularDecl, AngularTemplate?> angularTemplates = [];

        [GeneratedRegex("""<!--[\s\S]*?(?:-->|$)|\{\{(?<interpolation>[\s\S]*?)\}\}|<(?<tag>[A-Za-z0-9:_-]+)(?:[^'"<>]|'[^']*'|"[^"]*")*>|@let\s+(?<alias>[A-Za-z_$][\w$]*)\s*=\s*(?<value>[^;]+);""", RegexOptions.CultureInvariant)]
        private static partial Regex AngularTemplateTokens();
        [GeneratedRegex("""'[^']*'|"[^"]*"|\s\[(?<property>[^\]]+)\]\s*=\s*(?:'(?<expr>[^']*)'|"(?<expr>[^"]*)")""", RegexOptions.CultureInvariant)]
        private static partial Regex AngularAttributes();
        [GeneratedRegex("""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|\x60(?:\\.|[^\x60\\])*\x60|\|\||\|\s*(?<pipe>[A-Za-z_$][\w$]*)""", RegexOptions.CultureInvariant)]
        private static partial Regex AngularExpressionTokens();

        private AngularTemplate? Template(AngularDecl decl)
        {
            if (angularTemplates.TryGetValue(decl, out var template)) return template;
            return angularTemplates[decl] = LoadTemplate(decl);
        }
        private AngularTemplate? LoadTemplate(AngularDecl decl)
        {
            var file = decl.File;
            int value = decl.Property("template");
            bool external = value < 0;
            if (external == (decl.Property("templateUrl") < 0)) return null;
            if (external) value = decl.Property("templateUrl");
            AngularProof? producer = null;
            if (file.Kind(value) == "identifier")
            {
                var constants = file.Nodes(0).Where(n => file.Kind(n) == "variable_declarator" && file.Text(file.Field(n, "name")) == file.Text(value) &&
                    file.Text(file.Tree[n].Parent).StartsWith("const ", StringComparison.Ordinal) &&
                    file.Tree.Ancestors(n).All(a => file.Kind(a) is "lexical_declaration" or "export_statement" or "program")).Take(2).ToArray();
                if (constants is not [int binding]) return null;
                producer = new(file, binding, "frontend_template_constant_context", file.Text(value));
                value = file.Field(binding, "value");
            }
            SourceText source = file.Source;
            string text;
            int[] map;
            if (external)
            {
                if (file.AngularLiteral(value) is not { Length: > 0 } name || Path.IsPathRooted(name) || name.IndexOfAny(['\\', ':']) >= 0) return null;
                var host = input.Files[file.Path];
                try
                {
                    string root = ChangedPaths.Resolve(input.Root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
                    string full = ChangedPaths.Resolve(Path.GetFullPath(name, Path.GetDirectoryName(host.FullPath)!));
                    if (!full.StartsWith(root, StringComparison.Ordinal) || !File.Exists(full) || new FileInfo(full).Length > 512 * 1024) return null;
                    string rel = Path.GetRelativePath(root, full).Replace(Path.DirectorySeparatorChar, '/');
                    if (!sources.TryGetValue(rel, out var loaded)) sources[rel] = loaded = new(new SourceFile(full, rel, null));
                    source = loaded;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or ArgumentException) { return null; }
                text = Encoding.UTF8.GetString(source.Bytes);
                map = OriginalOffsets(text, 0);
            }
            else
            {
                if (file.Kind(value) is not ("string" or "template_string") || !file.Valid(value) || file.Nodes(value).Any(n => file.Kind(n) == "template_substitution")) return null;
                string literal = file.Text(value);
                if (literal.Length < 2 || !CookAngular(literal[1..^1], file.Tree[value].Start + 1, out text, out map)) return null;
            }
            var result = new AngularTemplate([], [], producer);
            foreach (Match token in AngularTemplateTokens().Matches(text))
            {
                var match = source.Match(map[token.Index], map[token.Index + token.Length], false);
                if (token.Groups["interpolation"] is { Success: true } expr) result.Bindings.Add(new(match, "", "text", expr.Value));
                else if (token.Groups["alias"] is { Success: true } alias) result.Aliases.Add((match, alias.Value, token.Groups["value"].Value));
                else if (token.Groups["tag"] is { Success: true } tag)
                    foreach (Match attr in AngularAttributes().Matches(token.Value))
                        if (attr.Groups["property"] is { Success: true } prop) result.Bindings.Add(new(match, tag.Value, prop.Value, attr.Groups["expr"].Value));
            }
            return result;
        }

        private static int[] OriginalOffsets(string text, int start)
        {
            int[] map = new int[text.Length + 1];
            int index = 0;
            foreach (var rune in text.EnumerateRunes())
            {
                for (int i = 0; i < rune.Utf16SequenceLength; i++) map[index++] = start;
                start += rune.Utf8SequenceLength;
            }
            map[index] = start;
            return map;
        }
        private static bool CookAngular(string raw, int start, out string text, out int[] offsets)
        {
            var original = OriginalOffsets(raw, start);
            if (!raw.Contains('\\')) { text = raw; offsets = original; return true; }
            var cooked = new StringBuilder();
            var map = new List<int>();
            text = ""; offsets = [];
            for (int i = 0; i < raw.Length;)
            {
                int at = i;
                var rune = Rune.GetRuneAt(raw, i);
                i += rune.Utf16SequenceLength;
                if (rune.Value == '\\')
                {
                    if (i == raw.Length) return false;
                    char ch = raw[i++];
                    if (ch == '\n') continue;
                    if (ch is 'u' or 'x')
                    {
                        int length = ch == 'u' ? 4 : 2;
                        if (i + length > raw.Length || !int.TryParse(raw.AsSpan(i, length), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out int code) || !Rune.TryCreate(code, out rune)) return false;
                        i += length;
                    }
                    else
                    {
                        int escaped = ch switch { 'n' => '\n', 'r' => '\r', 't' => '\t', '\'' or '"' or '\x60' or '\\' => ch, _ => -1 };
                        if (!Rune.TryCreate(escaped, out rune)) return false;
                    }
                }
                cooked.Append(rune.ToString());
                for (int j = 0; j < rune.Utf16SequenceLength; j++) map.Add(original[at]);
            }
            map.Add(original[^1]);
            text = cooked.ToString(); offsets = [.. map];
            return true;
        }
    }
}
