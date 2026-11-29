using System.Text.Json;

namespace Mehscan;

internal static class NodeYamlReview
{
    private static readonly string[] DependencySections = ["dependencies", "devDependencies", "optionalDependencies"];

    internal static bool DeclaresVersionFour(ReadOnlyMemory<byte> manifest)
    {
        try
        {
            using var package = JsonDocument.Parse(manifest);
            if (package.RootElement.ValueKind != JsonValueKind.Object) return false;
            bool found = false;
            foreach (string section in DependencySections)
            {
                if (!package.RootElement.TryGetProperty(section, out var dependencies) || dependencies.ValueKind != JsonValueKind.Object ||
                    !dependencies.TryGetProperty("js-yaml", out var declared)) continue;
                if (declared.ValueKind != JsonValueKind.String || !Version.TryParse(declared.GetString()!.TrimStart('^', '~', '='), out var version) || version.Major != 4)
                    return false;
                found = true;
            }
            return found;
        }
        catch (JsonException) { return false; }
    }
}
