using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;

namespace Mehscan;

internal static partial class Program
{
    private static void WriteResult<T>(T value, JsonTypeInfo<T> info, string? path)
    {
        if (path == null) Write(value, info);
        else JsonOutput.WriteFile(value, info, path);
    }

    private static void Write<T>(T value, JsonTypeInfo<T> info)
    {
        using var stdout = Console.OpenStandardOutput();
        JsonSerializer.Serialize(stdout, value, info);
        stdout.WriteByte((byte)'\n');
    }

    private static void WriteTimings(JsonObject result)
    {
        using var stderr = Console.OpenStandardError();
        using var writer = new Utf8JsonWriter(stderr);
        result.WriteTo(writer);
        writer.Flush();
        stderr.WriteByte((byte)'\n');
    }
}
