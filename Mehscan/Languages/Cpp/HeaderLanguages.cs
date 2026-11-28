using System.Text.Json;
using AstGrep;

namespace Mehscan;

internal sealed record CompilationCommand(string Directory, string File, string[]? Arguments, string? Command);

internal sealed class HeaderLanguages
{
    private readonly Dictionary<string, Language?> directories = new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
    private readonly Language fallback = Language.Cpp;

    public HeaderLanguages(string root)
    {
        string database = Path.Combine(root, "compile_commands.json");
        if (!File.Exists(database) || File.GetAttributes(database).HasFlag(FileAttributes.ReparsePoint)) return;
        try
        {
            using var input = File.OpenRead(database);
            foreach (var command in JsonSerializer.Deserialize(input, OutputContext.Default.CompilationCommandArray) ?? [])
            {
                if (command is not { Directory: not null, File: not null }) continue;
                string file = Path.GetFullPath(command.File, Path.GetFullPath(command.Directory, root));
                string directory = Path.GetDirectoryName(file)!;
                string[] arguments = command.Arguments is {Length: > 0} args ? args :
                    (command.Command ?? "").Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                int flag = Array.IndexOf(arguments, "-x");
                Language? language = flag >= 0 && flag + 1 < arguments.Length ? arguments[flag + 1] switch
                {
                    "c" or "c-header" => Language.C, "c++" or "c++-header" => Language.Cpp, _ => null
                } : Path.GetExtension(file).ToLowerInvariant() switch
                {
                    ".c" => Language.C, ".cc" or ".cpp" or ".cxx" or ".c++" => Language.Cpp, _ => null
                };
                if (language == null) continue;
                directories[directory] = directories.TryGetValue(directory, out var prior) && prior != language ? null : language;
            }
            if (directories.Count > 0 && directories.Values.All(l => l == Language.C)) fallback = Language.C;
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            directories.Clear();
        }
    }

    public Language Resolve(string file)
    {
        for (string? parent = Path.GetDirectoryName(file); parent != null; parent = Path.GetDirectoryName(parent))
            if (directories.TryGetValue(parent, out var language)) return language ?? fallback;
        return fallback;
    }
}
