using System.Text;

namespace Mehscan;

internal static class PhpConfiguration
{
    private static readonly string[] Keys = ["allow_url_fopen", "allow_url_include", "file_uploads"];

    internal static Dictionary<string, List<OperandFact>> Read(IEnumerable<SourceFile> files)
    {
        var facts = new Dictionary<string, List<OperandFact>>(StringComparer.Ordinal);
        foreach (var file in files.Where(file => Path.GetFileName(file.Relative).Equals("php.ini", StringComparison.OrdinalIgnoreCase)).Take(16))
        {
            try
            {
                var source = new SourceText(file);
                if (source.Bytes.Length > 262144) continue;
                foreach (var (start, end) in Lines(source.Bytes))
                {
                    var line = Encoding.UTF8.GetString(source.Bytes.AsSpan(start, end - start)).AsSpan().Trim();
                    foreach (string key in Keys)
                    {
                        if (!line.StartsWith(key, StringComparison.OrdinalIgnoreCase)) continue;
                        var setting = line[key.Length..].TrimStart();
                        if (setting.IsEmpty || setting[0] != '=') continue;
                        int comment = setting.IndexOf(';');
                        var value = (comment < 0 ? setting[1..] : setting[1..comment]).Trim().Trim('"').Trim('\'');
                        if (value.Length > 12 || !IsFlag(value)) continue;
                        if (!facts.TryGetValue(key, out var matches)) facts[key] = matches = [];
                        if (matches.Count < 4)
                            matches.Add(new("php_configuration", "semantic_definition", source.Locate(start, end), key + " = " + value.ToString(),
                                ["runtime_ini_selection", "deployment_overrides", "directive_scope"]));
                    }
                }
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException) { }
        }
        return facts;
    }

    private static bool IsFlag(ReadOnlySpan<char> value) => value is "0" or "1" ||
        value.Equals("on", StringComparison.OrdinalIgnoreCase) || value.Equals("off", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("true", StringComparison.OrdinalIgnoreCase) || value.Equals("false", StringComparison.OrdinalIgnoreCase);

    private static IEnumerable<(int Start, int End)> Lines(byte[] bytes)
    {
        int start = 0;
        while (start < bytes.Length)
        {
            int next = Array.IndexOf(bytes, (byte)'\n', start);
            int end = next < 0 ? bytes.Length : next;
            yield return (start, end);
            start = end + 1;
        }
    }
}
