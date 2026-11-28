using System.Globalization;
using System.Text;

namespace Mehscan;

// Read the literal project settings consumed by the built-in scan. MSBuild is never invoked.
internal sealed class DotnetProjects
{
    private readonly record struct Project(string Binary, string FrameworkOnly);
    private readonly Dictionary<string, Project> projects = new(StringComparer.Ordinal);

    public DotnetProjects(IEnumerable<SourceFile> files)
    {
        var inputs = files.Where(f => f.Relative.EndsWith(".csproj", StringComparison.Ordinal))
            .OrderBy(f => f.Relative, ChangedSnapshot.PathOrder);
        foreach (var file in inputs)
        {
            string dir = DirectoryOf(file.Relative);
            if (projects.ContainsKey(dir)) continue;
            try
            {
                string xml = ChangedSnapshot.Utf8.GetString(File.ReadAllBytes(file.FullPath));
                projects.Add(dir, Read(xml));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or DecoderFallbackException) { }
        }
    }

    public string Applicability(string path, bool binary)
    {
        string dir = DirectoryOf(path);
        while (true)
        {
            if (projects.TryGetValue(dir, out var project)) return binary ? project.Binary : project.FrameworkOnly;
            if (dir.Length == 0) return "unknown";
            dir = DirectoryOf(dir);
        }
    }

    private static string DirectoryOf(string path)
    {
        int slash = path.LastIndexOf('/');
        return slash < 0 ? "" : path[..slash];
    }

    private static Project Read(string xml)
    {
        bool Enabled(string name) => Values(xml, name).Any(v => v.Equals("true", StringComparison.OrdinalIgnoreCase));
        bool desktop = Enabled("UseWPF") || Enabled("UseWindowsForms");
        bool optIn = Enabled("EnableUnsafeBinaryFormatterSerialization"), web = false, compat = false, seenProject = false;
        foreach (var range in xml.AsSpan().Split('<'))
        {
            var part = xml.AsSpan()[range].TrimStart();
            if (!seenProject && part.StartsWith("Project", StringComparison.Ordinal))
            {
                seenProject = true;
                web = string.Equals(Attribute(part[7..], "Sdk"), "Microsoft.NET.Sdk.Web", StringComparison.OrdinalIgnoreCase);
            }
            if (part.StartsWith("PackageReference", StringComparison.Ordinal))
                compat |= string.Equals(Attribute(part[16..], "Include") ?? Attribute(part[16..], "Update"),
                    "System.Runtime.Serialization.Formatters", StringComparison.OrdinalIgnoreCase);
        }
        string? binary = null, framework = null;
        foreach (var value in Values(xml, "TargetFramework").Concat(Values(xml, "TargetFrameworks")))
            foreach (var range in value.AsSpan().Split(';'))
            {
                var tfm = value.AsSpan()[range].Trim();
                if (tfm.IsEmpty) continue;
                bool legacy = tfm.StartsWith("net4", StringComparison.OrdinalIgnoreCase) && !tfm.Contains('.');
                string b = "unknown", f = "unknown";
                if (legacy) b = f = "active";
                else
                {
                    int prefix = tfm.StartsWith("netcoreapp", StringComparison.OrdinalIgnoreCase) ? 10 :
                        tfm.StartsWith("net", StringComparison.OrdinalIgnoreCase) ? 3 : 0;
                    int dot = tfm.IndexOf('.');
                    if (prefix > 0 && dot > prefix && tfm[prefix] != '-' && uint.TryParse(tfm[prefix..dot], NumberStyles.AllowLeadingSign,
                        CultureInfo.InvariantCulture, out uint major))
                    {
                        bool active = major switch { <= 4 => true, <= 7 => optIn || !web, 8 => optIn || desktop, _ => optIn && compat };
                        b = active ? "active" : "non-executing";
                        f = "non-executing";
                    }
                }
                binary = binary == null || binary == b ? b : "unknown";
                framework = framework == null || framework == f ? f : "unknown";
            }
        return new(binary ?? "unknown", framework ?? "unknown");
    }

    private static IEnumerable<string> Values(string xml, string name)
    {
        string open = $"<{name}>", close = $"</{name}>";
        for (int cursor = 0; cursor < xml.Length;)
        {
            int start = xml.IndexOf(open, cursor, StringComparison.Ordinal);
            if (start < 0) yield break;
            start += open.Length;
            int end = xml.IndexOf(close, start, StringComparison.Ordinal);
            if (end < 0) yield break;
            yield return xml[start..end].Trim();
            cursor = end + close.Length;
        }
    }

    private static string? Attribute(ReadOnlySpan<char> part, string name)
    {
        foreach (char quote in "\"'")
        {
            string marker = $"{name}={quote}";
            int index = part.IndexOf(marker, StringComparison.Ordinal);
            if (index < 0) continue;
            var tail = part[(index + marker.Length)..];
            int end = tail.IndexOf(quote);
            if (end >= 0) return tail[..end].ToString();
        }
        return null;
    }
}
