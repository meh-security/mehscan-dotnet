using System.Text.Json;
using AstGrep;

namespace Mehscan;

internal sealed record CompilationCommand(string Directory, string File, string[]? Arguments, string? Command);
internal readonly record struct BuildSymbol(bool Defined, string? Value);

internal sealed partial class NativeBuildProfiles
{
    private sealed record Profile(Language? Language, Dictionary<string, BuildSymbol> Symbols);
    private static readonly StringComparer PathComparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
    private readonly Dictionary<string, Profile> directories = new(PathComparer);
    private readonly Dictionary<string, Profile> profiles = new(PathComparer);
    private readonly string root;
    private readonly Func<string, bool> ignoredBuildFile;
    private readonly bool projectDirectory;
    private readonly bool hasCompilationDatabase;
    private Language fallback = Language.Cpp;
    internal string? Diagnostic { get; }

    public NativeBuildProfiles(string root, Func<string, bool> ignoredBuildFile)
    {
        root = Path.TrimEndingDirectorySeparator(root);
        this.root = root;
        this.ignoredBuildFile = ignoredBuildFile;
        if (!(projectDirectory = Directory.Exists(root))) return;
        string database = Path.Combine(root, "compile_commands.json");
        if (!(hasCompilationDatabase = ChangedPaths.Kind(database) == PathKind.File)) return;
        try
        {
            using var input = File.OpenRead(database);
            foreach (var command in JsonSerializer.Deserialize(input, OutputContext.Default.CompilationCommandArray) ?? [])
            {
                if (command is not { Directory: not null, File: not null }) continue;
                string file = Path.GetFullPath(command.File, Path.GetFullPath(command.Directory, root));
                string directory = Path.GetDirectoryName(file)!;
                string relative = Path.GetRelativePath(root, file);
                if (relative == ".." || relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) || Path.IsPathFullyQualified(relative)) continue;
                string[] arguments = command.Arguments is { Length: > 0 } args ? args : CommandArguments(command.Command).ToArray();
                var (language, symbols) = ReadFlags(file, arguments);
                if (language == null) continue;
                AddProfile(profiles, file, language.Value, symbols);
                AddProfile(directories, directory, language.Value, symbols);
            }
            if (directories.Count > 0 && directories.Values.All(p => p.Language == Language.C)) fallback = Language.C;
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            directories.Clear();
            profiles.Clear();
            Diagnostic = "compile_commands.json could not be read or parsed: " + e.Message;
        }
    }

    private static void AddProfile(Dictionary<string, Profile> index, string path, Language language, Dictionary<string, BuildSymbol> symbols)
    {
        if (!index.TryGetValue(path, out var prior))
        {
            index.Add(path, new(language, new(symbols, StringComparer.Ordinal)));
            return;
        }
        Intersect(prior.Symbols, symbols);
        if (prior.Language != language && prior.Language != null) index[path] = prior with { Language = null };
    }

    internal (Language Language, IReadOnlyDictionary<string, BuildSymbol>? Symbols) Resolve(string file, Language inferred)
    {
        if (!projectDirectory) return (inferred, null);
        if (profiles.TryGetValue(file, out var profile))
            return (profile.Language ?? inferred, profile.Symbols.Count == 0 ? null : profile.Symbols);
        bool header = Path.GetExtension(file).Equals(".h", StringComparison.OrdinalIgnoreCase);
        if (!hasCompilationDatabase)
        {
            if (!header) return (inferred, StaticSymbols(file, inferred));
            var c = StaticSymbols(file, Language.C);
            var cpp = StaticSymbols(file, Language.Cpp);
            if (c == null || cpp == null) return (inferred, null);
            var common = new Dictionary<string, BuildSymbol>(c, StringComparer.Ordinal);
            Intersect(common, cpp);
            return (inferred, common.Count == 0 ? null : common);
        }
        for (string? parent = Path.GetDirectoryName(file); parent != null; parent = Path.GetDirectoryName(parent))
        {
            if (directories.TryGetValue(parent, out var directory))
                return (header ? directory.Language ?? fallback : inferred, directory.Symbols.Count == 0 ? null : directory.Symbols);
            if (PathComparer.Equals(parent, root)) break;
        }
        return (header ? fallback : inferred, null);
    }

    private static void Intersect(Dictionary<string, BuildSymbol> keep, IReadOnlyDictionary<string, BuildSymbol> other)
    {
        foreach (string key in keep.Keys.Where(key => !other.TryGetValue(key, out var value) || keep[key] != value).ToArray())
            keep.Remove(key);
    }

    private static (Language? Language, Dictionary<string, BuildSymbol> Symbols) ReadFlags(string file, string[] arguments)
    {
        var symbols = new Dictionary<string, BuildSymbol>(StringComparer.Ordinal);
        var language = Repository.LanguageFor(file);
        for (int i = 1; i < arguments.Length; i++)
        {
            string token = arguments[i];
            if (token is "/TC" or "/TP")
                language = token == "/TC" ? Language.C : Language.Cpp;
            else if (token.StartsWith("-x", StringComparison.Ordinal))
            {
                string mode = token.Length > 2 ? token[2..] : i + 1 < arguments.Length ? arguments[++i] : "";
                language = mode switch { "c" or "c-header" => Language.C, "c++" or "c++-header" => Language.Cpp, "none" => Repository.LanguageFor(file), _ => null };
            }
            else if (token.Length >= 2 && token[0] is '-' or '/' && token[1] is 'D' or 'U')
            {
                bool define = token[1] == 'D';
                string item = token.Length > 2 ? token[2..] : i + 1 < arguments.Length ? arguments[++i] : "";
                int equals = item.IndexOf('=');
                string name = equals < 0 ? item : item[..equals];
                if (NativeCallIndex.Identifier(name)) symbols[name] = new(define, define ? (equals < 0 ? "1" : item[(equals + 1)..]) : null);
            }
        }
        return (language, symbols);
    }

    private static IEnumerable<string> CommandArguments(string? command)
    {
        if (command == null) yield break;
        var token = new System.Text.StringBuilder();
        char quote = '\0';
        for (int i = 0; i < command.Length; i++)
        {
            char c = command[i];
            if (quote != '\0')
            {
                if (c == quote) quote = '\0';
                else if (c == '\\' && quote == '"' && i + 1 < command.Length && command[i + 1] == quote)
                    token.Append(command[++i]);
                else token.Append(c);
            }
            else if (c is '"' or '\'') quote = c;
            else if (char.IsWhiteSpace(c))
            {
                if (token.Length == 0) continue;
                yield return token.ToString();
                token.Clear();
            }
            else token.Append(c);
        }
        if (quote == '\0' && token.Length > 0) yield return token.ToString();
    }
}
