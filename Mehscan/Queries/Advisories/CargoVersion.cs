using System.Globalization;
using System.Text.RegularExpressions;

namespace Mehscan;

// Cargo compares only fields specified by a comparator. In particular, >1.2
// excludes all of 1.2.x. A bare 0.x version has narrower caret compatibility.
internal sealed partial record CargoVersion(ulong Major, ulong Minor, ulong Patch, bool Prerelease)
{
    [GeneratedRegex(@"\A(?<major>0|[1-9][0-9]*)(?:\.(?<minor>0|[1-9][0-9]*|[xX*])(?:\.(?<patch>0|[1-9][0-9]*|[xX*]))?)?(?:-(?<pre>[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?(?:\+(?<build>[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?\z", RegexOptions.CultureInvariant)]
    private static partial Regex Components();

    private sealed record Bound(ulong Major, ulong? Minor, ulong? Patch, bool Pre, bool Wildcard);

    private static Bound ParseBound(string value)
    {
        var m = Components().Match(value);
        if (!m.Success) throw new FormatException("invalid semantic version");
        ulong? Number(string key)
        {
            string part = m.Groups[key].Value;
            if (part is "" or "x" or "X" or "*") return null;
            if (ulong.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out ulong n)) return n;
            throw new FormatException("version number exceeds unsigned 64-bit range");
        }
        var minor = Number("minor");
        var patch = Number("patch");
        bool pre = m.Groups["pre"].Success;
        if (patch.HasValue && !minor.HasValue || !patch.HasValue && (pre || m.Groups["build"].Success))
            throw new FormatException("invalid partial version");
        if (pre && m.Groups["pre"].Value.Split('.').Any(id => id.Length > 1 && id[0] == '0' && id.All(char.IsAsciiDigit)))
            throw new FormatException("leading zero in numeric prerelease identifier");
        return new(Number("major")!.Value, minor, patch, pre,
            m.Groups["minor"].Success && !minor.HasValue || m.Groups["patch"].Success && !patch.HasValue);
    }

    public static CargoVersion Parse(string value)
    {
        var b = ParseBound(value);
        if (b.Minor == null || b.Patch == null) throw new FormatException("expected major.minor.patch");
        return new(b.Major, b.Minor.Value, b.Patch.Value, b.Pre);
    }

    public bool Matches(string requirement)
    {
        if (requirement.Trim(' ') is "*" or "X" or "x") return true;
        string[] parts = requirement.Split(',');
        if (parts.Length > 32) throw new FormatException("too many comparators");
        bool result = true;
        foreach (string part in parts)
        {
            string expr = part.Trim(' ');
            int len = expr.StartsWith(">=") || expr.StartsWith("<=") ? 2 :
                expr.Length > 0 && expr[0] is '<' or '>' or '=' or '^' or '~' ? 1 : 0;
            var b = ParseBound(expr[len..].TrimStart(' '));
            string op = len > 0 ? expr[..len] : b.Wildcard ? "=" : "^";
            int cmp = Major.CompareTo(b.Major);
            if (cmp == 0 && b.Minor is {} minor) cmp = Minor.CompareTo(minor);
            if (cmp == 0 && b.Patch is {} patch) cmp = Patch.CompareTo(patch);
            if (cmp == 0 && b.Pre) cmp = 1; // Registry prereleases are separately reported.
            result &= op switch
            {
                "=" => cmp == 0,
                ">" => cmp > 0, "<" => cmp < 0, ">=" => cmp >= 0, "<=" => cmp <= 0,
                "~" => cmp >= 0 && Major == b.Major && (b.Minor == null || Minor == b.Minor),
                "^" => cmp >= 0 && Major == b.Major && (Major != 0 || b.Minor == null || Minor == b.Minor &&
                    (Minor != 0 || b.Patch == null || Patch == b.Patch)),
                _ => throw new FormatException("invalid comparison operator")
            };
        }
        return result;
    }
}
