using System.Text.RegularExpressions;
using AstGrep;

namespace Mehscan;

internal sealed partial class NativeBuildProfiles
{
    private sealed record StaticTarget(Language? Language, string[] Sources, Dictionary<string, BuildSymbol> Symbols);
    private readonly Dictionary<string, StaticTarget[]> staticProfiles = new(PathComparer);

    private IReadOnlyDictionary<string, BuildSymbol>? StaticSymbols(string file, Language language)
    {
        for (string? directory = Path.GetDirectoryName(file); directory != null; directory = Path.GetDirectoryName(directory))
        {
            var relative = Path.GetRelativePath(directory, file).Replace('\\', '/');
            if (!staticProfiles.TryGetValue(directory, out var targets))
                staticProfiles.Add(directory, targets = ReadStaticBuild(directory));
            Dictionary<string, BuildSymbol>? symbols = null;
            foreach (var target in targets)
            {
                if (target.Language != null && target.Language != language ||
                    target.Sources.Length > 0 && !target.Sources.Contains(relative, StringComparer.Ordinal)) continue;
                if (symbols == null) symbols = new(target.Symbols, StringComparer.Ordinal);
                else Intersect(symbols, target.Symbols);
            }
            if (symbols != null) return symbols.Count == 0 ? null : symbols;
            if (PathComparer.Equals(directory, root) || PathComparer.Equals(file, root)) break;
        }
        return null;
    }

    private static StaticTarget[] ReadStaticBuild(string directory)
    {
        List<StaticTarget> targets = [];
        Parse("CMakeLists.txt", ParseCMake);
        Parse("meson.build", ParseMeson);
        Parse("BUILD.bazel", ParseBazel);
        Parse("BUILD", ParseBazel);
        return [.. targets];

        void Parse(string name, Func<string, IEnumerable<StaticTarget>> reader)
        {
            string path = Path.Combine(directory, name);
            if (ChangedPaths.Kind(path) != PathKind.File) return;
            try
            {
                if (new FileInfo(path).Length > 65536) return;
                targets.AddRange(reader(WholeLineComment().Replace(File.ReadAllText(path), "")));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or RegexMatchTimeoutException) { }
        }
    }

    private static IEnumerable<StaticTarget> ParseCMake(string text)
    {
        if (!TopLevelCalls(text, out var calls) || calls.Any(c => c.Name is not
            ("project" or "cmake_minimum_required" or "add_executable" or "add_library" or "target_compile_definitions"))) yield break;
        var definitions = calls.Where(c => c.Name == "target_compile_definitions")
            .Select(c => CommandArguments(c.Body).ToArray()).Where(parts => parts.Length >= 3 &&
                parts[1] is "PRIVATE" or "PUBLIC").ToArray();
        foreach (var (name, body) in calls)
        {
            if (name is not ("add_executable" or "add_library")) continue;
            var parts = CommandArguments(body).ToArray();
            if (parts.Length < 2) continue;
            var sources = parts[1..].Where(IsSource).ToArray();
            if (sources.Length == 0) continue;
            var symbols = new Dictionary<string, BuildSymbol>(StringComparer.Ordinal);
            foreach (var define in definitions.Where(d => d[0] == parts[0]).SelectMany(d => d.Skip(2)))
                AddStaticSymbol(symbols, define);
            yield return new(null, sources, symbols);
        }
    }

    private static IEnumerable<StaticTarget> ParseMeson(string text)
    {
        if (!TopLevelCalls(text, out var calls) || calls.Any(c => c.Name is not ("project" or "add_project_arguments"))) yield break;
        var byLanguage = new Dictionary<Language, Dictionary<string, BuildSymbol>>();
        foreach (var (name, body) in calls)
        {
            if (name != "add_project_arguments") continue;
            var match = MesonArguments().Match(body);
            if (!match.Success) yield break;
            var language = match.Groups["language"].Value == "c" ? Language.C : Language.Cpp;
            if (!byLanguage.TryGetValue(language, out var current)) byLanguage[language] = current = new(StringComparer.Ordinal);
            foreach (Match item in QuotedValue().Matches(match.Groups["flags"].Value))
            {
                string flag = item.Groups["value"].Value;
                if (flag.StartsWith("-D", StringComparison.Ordinal)) AddStaticSymbol(current, flag[2..]);
            }
        }
        foreach (var (language, symbols) in byLanguage) yield return new(language, [], symbols);
    }

    private static IEnumerable<StaticTarget> ParseBazel(string text)
    {
        if (!TopLevelCalls(text, out var calls) || calls.Any(c => c.Name is not ("cc_binary" or "cc_library" or "cc_test" or "load" or "package"))) yield break;
        foreach (var (name, body) in calls)
        {
            if (name is not ("cc_binary" or "cc_library" or "cc_test")) continue;
            if (body.Contains("copts", StringComparison.Ordinal)) continue;
            var match = BazelSources().Match(body);
            var sources = QuotedValue().Matches(match.Groups["items"].Value).Select(m => m.Groups["value"].Value).Where(IsSource).ToArray();
            if (sources.Length == 0) continue;
            var symbols = new Dictionary<string, BuildSymbol>(StringComparer.Ordinal);
            foreach (Match list in BazelDefines().Matches(body))
                foreach (Match value in QuotedValue().Matches(list.Groups["items"].Value))
                    AddStaticSymbol(symbols, value.Groups["value"].Value);
            yield return new(null, sources, symbols);
        }
    }

    private static bool TopLevelCalls(string text, out List<(string Name, string Body)> calls)
    {
        calls = [];
        if (text.Contains('$') || text.Contains('\\') || text.Contains(';')) return false;
        int position = 0;
        foreach (Match match in StaticCall().Matches(text))
        {
            if (!text.AsSpan(position, match.Index - position).Trim().IsEmpty) return false;
            calls.Add((match.Groups["name"].Value, match.Groups["body"].Value));
            position = match.Index + match.Length;
        }
        return text.AsSpan(position).Trim().IsEmpty;
    }

    private static bool IsSource(string text) => !Path.IsPathRooted(text) && !text.Split('/').Any(p => p is "" or "." or "..") &&
        Repository.LanguageFor(text) is Language.C or Language.Cpp;

    private static void AddStaticSymbol(Dictionary<string, BuildSymbol> symbols, string text)
    {
        int at = text.IndexOf('=');
        string name = at < 0 ? text : text[..at];
        string value = at < 0 ? "1" : text[(at + 1)..];
        if (NativeCallIndex.Identifier(name) && (value is "true" or "false" || long.TryParse(value, out _)))
            symbols[name] = new(true, value);
    }

    [GeneratedRegex(@"(?m)^\s*#[^\r\n]*", RegexOptions.CultureInvariant, 500)]
    private static partial Regex WholeLineComment();
    [GeneratedRegex(@"(?<name>[A-Za-z_]\w*)\s*\((?<body>[^()]*)\)", RegexOptions.CultureInvariant, 500)]
    private static partial Regex StaticCall();
    [GeneratedRegex("""^\s*(?<flags>(?:['"][^'"]+['"]\s*,\s*)+)language\s*:\s*['"](?<language>c|cpp)['"]\s*,?\s*$""", RegexOptions.CultureInvariant, 500)]
    private static partial Regex MesonArguments();
    [GeneratedRegex("""['"](?<value>[^'"]+)['"]""", RegexOptions.CultureInvariant, 500)]
    private static partial Regex QuotedValue();
    [GeneratedRegex("""\bsrcs\s*=\s*\[(?<items>(?:\s*['"][^'"]+['"]\s*,?\s*)+)\]""", RegexOptions.CultureInvariant, 500)]
    private static partial Regex BazelSources();
    [GeneratedRegex("""\b(?:defines|local_defines)\s*=\s*\[(?<items>(?:\s*['"][^'"]+['"]\s*,?\s*)+)\]""", RegexOptions.CultureInvariant, 500)]
    private static partial Regex BazelDefines();
}
