using System.Text;
using System.Text.RegularExpressions;

namespace Mehscan;

// Paths are relative to the ignore file. Directory traversal prunes excluded
// parents, which also prevents a later negation from re-admitting a child.
internal sealed class IgnorePattern
{
    private readonly Regex? expression;
    private readonly bool directoryOnly;
    public bool Negate { get; }

    public IgnorePattern(string line)
    {
        while (line.EndsWith(' ') && !line.EndsWith(@"\ ", StringComparison.Ordinal)) line = line[..^1];
        if (line.Length == 0 || line[0] == '#') return;
        Negate = line[0] == '!';
        if (Negate) line = line[1..];
        directoryOnly = line.EndsWith('/');
        if (directoryOnly) line = line[..^1];
        if (line.Length == 0) return;
        bool anchored = line.Contains('/');
        line = line.TrimStart('/');
        expression = Compile(line, anchored, workspace: false);
    }

    internal static Regex? CompileWorkspace(string pattern) => Compile(pattern, anchored: true, workspace: true);

    private static Regex? Compile(string line, bool anchored, bool workspace)
    {
        bool alternatives = false;
        var pattern = new StringBuilder(anchored ? @"\A" : @"\A(?:.*/)?");
        for (int i = 0; i < line.Length; i++)
        {
            switch (line[i])
            {
                case '\\' when i + 1 < line.Length:
                    pattern.Append(Regex.Escape(line[++i].ToString()));
                    break;
                case '?':
                    pattern.Append("[^/]");
                    break;
                case '*':
                    int first = i;
                    while (i + 1 < line.Length && line[i + 1] == '*') i++;
                    bool globstar = i > first && (first == 0 || line[first - 1] == '/');
                    if (globstar && i + 1 == line.Length) pattern.Append(".*");
                    else if (globstar && line[i + 1] == '/') { pattern.Append("(?:.*/)?"); i++; }
                    else pattern.Append("[^/]*");
                    break;
                case '{' when workspace:
                    if (alternatives) return null;
                    alternatives = true;
                    pattern.Append("(?:");
                    break;
                case '}' when workspace:
                    if (!alternatives) return null;
                    alternatives = false;
                    pattern.Append(')');
                    break;
                case ',' when alternatives:
                    pattern.Append('|');
                    break;
                case '[' when line.IndexOf(']', i + 1) is var close && close > i + 1:
                    var chars = line.AsSpan(i + 1, close - i - 1);
                    pattern.Append('[');
                    if (chars[0] is '!' or '^') { pattern.Append('^'); chars = chars[1..]; }
                    pattern.Append(chars).Append(']');
                    i = close;
                    break;
                case '[' when workspace:
                    return null;
                default:
                    pattern.Append(Regex.Escape(line[i].ToString()));
                    break;
            }
        }
        if (alternatives) return null;
        try { return new(pattern.Append(@"\z").ToString(), RegexOptions.CultureInvariant | RegexOptions.Singleline | RegexOptions.NonBacktracking); }
        catch (Exception error) when (error is ArgumentException or NotSupportedException) { return null; }
    }

    public bool Matches(ReadOnlySpan<char> path, bool directory) =>
        expression != null && (!directoryOnly || directory) && expression.IsMatch(path);
}
