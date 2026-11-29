using AstGrep;

namespace Mehscan;

internal sealed partial class NativeBuildProfiles
{
    private enum BuildSystem { CMake, Meson, Bazel }
    private sealed record StaticTarget(BuildSystem System, Language? Language, string[]? Sources, Dictionary<string, BuildSymbol> Symbols);
    private sealed record StaticDirectory(StaticTarget[] Scopes)
    {
        internal Dictionary<Language, IReadOnlyDictionary<string, BuildSymbol>?> Defaults { get; } = [];
    }

    private readonly Dictionary<string, StaticDirectory> staticDirectories = new(PathComparer);
    private readonly Dictionary<string, List<StaticTarget>> staticVariants = new(PathComparer);

    private IReadOnlyDictionary<string, BuildSymbol>? StaticSymbols(string file, Language language)
    {
        var directory = StaticContext(Path.GetDirectoryName(file)!);
        if (staticVariants.TryGetValue(file, out var variants)) return ResolveStaticSymbols(directory.Scopes, variants, language);
        if (directory.Scopes.Length == 0) return null;
        if (!directory.Defaults.TryGetValue(language, out var result))
            directory.Defaults.Add(language, result = ResolveStaticSymbols(directory.Scopes, [], language));
        return result;
    }

    private StaticDirectory StaticContext(string directory)
    {
        if (staticDirectories.TryGetValue(directory, out var existing)) return existing;
        StaticTarget[] inherited = PathComparer.Equals(directory, root) ? [] : StaticContext(Path.GetDirectoryName(directory)!).Scopes;
        var local = ReadStaticBuild(directory);
        foreach (var target in local)
        {
            if (target.Sources == null) continue;
            foreach (string source in target.Sources)
            {
                string path = Path.GetFullPath(source, directory);
                if (!staticVariants.TryGetValue(path, out var variants)) staticVariants.Add(path, variants = []);
                variants.Add(target);
            }
        }
        var context = new StaticDirectory(local.Any(t => t.Sources == null)
            ? [.. inherited, .. local.Where(t => t.Sources == null)] : inherited);
        staticDirectories.Add(directory, context);
        return context;
    }

    private static IReadOnlyDictionary<string, BuildSymbol>? ResolveStaticSymbols(
        StaticTarget[] scopes, List<StaticTarget> variants, Language language)
    {
        Dictionary<string, BuildSymbol>? result = null;
        foreach (var system in scopes.Concat(variants).Where(t => t.Language == null || t.Language == language).GroupBy(t => t.System))
        {
            var inherited = system.Where(t => t.Sources == null).Select(t => t.Symbols).ToArray();
            var targets = system.Where(t => t.Sources != null).Select(t => t.Symbols).ToArray();
            if (targets.Length == 0) targets = [new(StringComparer.Ordinal)];
            Dictionary<string, BuildSymbol>? common = null;
            foreach (var target in targets)
            {
                var current = ConsistentSymbols(inherited.Append(target).SelectMany(s => s));
                if (common == null) common = current;
                else Intersect(common, current);
            }
            if (result == null) result = common;
            else Intersect(result, common!);
        }
        return result is { Count: > 0 } ? result : null;
    }

    private StaticTarget[] ReadStaticBuild(string directory)
    {
        List<StaticTarget> targets = [];
        Read("CMakeLists.txt", ParseCMake);
        Read("meson.build", ParseMeson);
        Read("BUILD.bazel", ParseBazel);
        Read("BUILD", ParseBazel);
        return [.. targets];

        void Read(string file, Func<string, IEnumerable<StaticTarget>> parser)
        {
            string path = Path.Combine(directory, file);
            if (ChangedPaths.Kind(path) != PathKind.File || ignoredBuildFile(path)) return;
            try
            {
                if (new FileInfo(path).Length <= 65536)
                    targets.AddRange(parser(File.ReadAllText(path)));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }

    private static IEnumerable<StaticTarget> ParseCMake(string text)
    {
        // Bracket arguments can contain arbitrary script text. Leave files with these arguments unresolved.
        if (text.Contains("[[", StringComparison.Ordinal) || text.Contains("[=", StringComparison.Ordinal)) yield break;
        var sources = new Dictionary<string, string[]>(StringComparer.Ordinal);
        var definitions = new Dictionary<string, List<KeyValuePair<string, BuildSymbol>>>(StringComparer.Ordinal);
        List<KeyValuePair<string, BuildSymbol>> global = [];
        int depth = 0;
        foreach (var (call, body, _) in BuildCalls(text))
        {
            string name = call.ToLowerInvariant();
            if (name is "if" or "foreach" or "while" or "function" or "macro" or "block") { depth++; continue; }
            if (name is "endif" or "endforeach" or "endwhile" or "endfunction" or "endmacro" or "endblock")
            {
                depth = Math.Max(0, depth - 1);
                continue;
            }
            if (depth != 0 || name is not ("add_compile_definitions" or "add_definitions" or "add_executable" or
                "add_library" or "target_compile_definitions")) continue;
            var args = CommandArguments(body).ToArray();
            if (name is "add_compile_definitions" or "add_definitions")
            {
                global.AddRange(ParseSymbols(args, allowBare: name == "add_compile_definitions"));
                continue;
            }
            if (args.Length == 0 || !NativeCallIndex.Identifier(args[0])) continue;
            if (name is "add_executable" or "add_library")
                sources[args[0]] = args.Skip(1).Where(IsSource).ToArray();
            if (name != "target_compile_definitions") continue;
            if (!definitions.TryGetValue(args[0], out var facts)) definitions[args[0]] = facts = [];
            bool active = false;
            foreach (string arg in args.Skip(1))
            {
                if (arg is "INTERFACE" or "PRIVATE" or "PUBLIC") active = arg != "INTERFACE";
                else if (active && BuildFact(arg, allowBare: true) is {} fact) facts.Add(fact);
            }
        }
        if (global.Count > 0) yield return new(BuildSystem.CMake, null, null, ConsistentSymbols(global));
        foreach (var (target, files) in sources)
            if (files.Length > 0) yield return new(BuildSystem.CMake, null, files, ConsistentSymbols(definitions.GetValueOrDefault(target) ?? []));
    }

    private static IEnumerable<StaticTarget> ParseMeson(string text)
    {
        var starts = new List<(int Start, int End)>();
        int depth = 0, offset = 0;
        foreach (var line in text.AsSpan().Split('\n'))
        {
            var value = text.AsSpan()[line].TrimStart();
            int comment = value.IndexOf('#');
            if (comment >= 0) value = value[..comment];
            if (StartsWord(value, "if") || StartsWord(value, "foreach")) depth++;
            if (depth == 0) starts.Add((offset, line.End.Value));
            if (value.TrimEnd() is "endif" or "endforeach") depth = Math.Max(0, depth - 1);
            offset = line.End.Value + 1;
        }
        int range = 0;
        foreach (var (name, body, start) in BuildCalls(text))
        {
            while (range < starts.Count && starts[range].End < start) range++;
            if (range >= starts.Count || starts[range].Start > start) continue;
            if (name is not ("add_project_arguments" or "add_global_arguments" or "executable" or "library" or
                "shared_library" or "static_library" or "both_libraries")) continue;
            var parts = BuildArguments(body);
            if (name is "add_project_arguments" or "add_global_arguments")
            {
                if (parts.Any(p => p.StartsWith("native:", StringComparison.Ordinal) || p.StartsWith("native ", StringComparison.Ordinal))) continue;
                var symbols = ConsistentSymbols(ParseSymbols(parts.TakeWhile(p => !p.Contains(':')).SelectMany(LiteralStrings), false));
                foreach (string language in LiteralStrings(Attribute(parts, "language", ':')))
                    if (language is "c" or "cpp" && symbols.Count != 0)
                        yield return new(BuildSystem.Meson, language == "c" ? Language.C : Language.Cpp, null, symbols);
                continue;
            }
            var files = parts.Skip(1).TakeWhile(p => !p.Contains(':')).SelectMany(LiteralStrings).Where(IsSource);
            foreach (var group in files.GroupBy(Repository.LanguageFor))
            {
                string key = group.Key == Language.C ? "c_args" : "cpp_args";
                var symbols = ConsistentSymbols(ParseSymbols(LiteralStrings(Attribute(parts, key, ':')), false));
                yield return new(BuildSystem.Meson, group.Key, [.. group], symbols);
            }
        }
    }

    private static bool StartsWord(ReadOnlySpan<char> text, ReadOnlySpan<char> word) =>
        text.StartsWith(word, StringComparison.Ordinal) && (text.Length == word.Length || char.IsWhiteSpace(text[word.Length]));

    private static IEnumerable<StaticTarget> ParseBazel(string text)
    {
        foreach (var (name, body, start) in BuildCalls(text))
        {
            if (name is not ("cc_binary" or "cc_library" or "cc_test") || start > 0 && text[start - 1] != '\n') continue;
            var parts = BuildArguments(body);
            var files = LiteralStrings(Attribute(parts, "srcs", '=')).Where(IsSource);
            var definitions = ParseSymbols(LiteralStrings(Attribute(parts, "defines", '=')).Concat(
                LiteralStrings(Attribute(parts, "local_defines", '='))), true).ToArray();
            foreach (var group in files.GroupBy(Repository.LanguageFor))
            {
                string key = group.Key == Language.C ? "conlyopts" : "cxxopts";
                var flags = LiteralStrings(Attribute(parts, "copts", '=')).Concat(LiteralStrings(Attribute(parts, key, '=')));
                yield return new(BuildSystem.Bazel, group.Key, [.. group], ConsistentSymbols(definitions.Concat(ParseSymbols(flags, false))));
            }
        }
    }

    private static string Attribute(string[] parts, string name, char assignment)
    {
        foreach (string part in parts)
        {
            int delimiter = part.IndexOf(assignment);
            if (delimiter > 0 && part.AsSpan(0, delimiter).Trim().SequenceEqual(name)) return part[(delimiter + 1)..].Trim();
        }
        return "";
    }

    private static bool IsSource(string text) => !Path.IsPathRooted(text) && !text.Split('/').Any(p => p is "" or "." or "..") &&
        text.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.' or '/' or '+') &&
        Repository.LanguageFor(text) is Language.C or Language.Cpp;

    private static IEnumerable<KeyValuePair<string, BuildSymbol>> ParseSymbols(IEnumerable<string> values, bool allowBare)
    {
        foreach (string value in values)
            if (BuildFact(value, allowBare) is {} fact) yield return fact;
    }

    private static KeyValuePair<string, BuildSymbol>? BuildFact(string text, bool allowBare)
    {
        bool defined = !text.StartsWith("-U", StringComparison.Ordinal);
        if (!defined || text.StartsWith("-D", StringComparison.Ordinal)) text = text[2..];
        else if (!allowBare) return null;
        int eq = text.IndexOf('=');
        string name = eq < 0 ? text : text[..eq];
        string value = eq < 0 ? "1" : text[(eq + 1)..];
        if (!NativeCallIndex.Identifier(name) || !defined && eq >= 0 ||
            !(value is "true" or "false" || long.TryParse(value, System.Globalization.CultureInfo.InvariantCulture, out _))) return null;
        return new(name, new(defined, defined ? value : null));
    }

    private static Dictionary<string, BuildSymbol> ConsistentSymbols(IEnumerable<KeyValuePair<string, BuildSymbol>> facts)
    {
        var symbols = new Dictionary<string, BuildSymbol>(StringComparer.Ordinal);
        var conflicts = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (name, value) in facts)
            if (!symbols.TryAdd(name, value) && symbols[name] != value) conflicts.Add(name);
        foreach (string conflict in conflicts) symbols.Remove(conflict);
        return symbols;
    }
}
