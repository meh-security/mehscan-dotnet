using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace Mehscan;

internal static class JsonOutput
{
    internal static void WriteResult<T>(T value, JsonTypeInfo<T> info, string? path)
    {
        if (path == null) Write(value, info);
        else File.WriteAllBytes(path, JsonSerializer.SerializeToUtf8Bytes(value, info));
    }

    internal static void Write<T>(T value, JsonTypeInfo<T> info)
    {
        using var stdout = Console.OpenStandardOutput();
        JsonSerializer.Serialize(stdout, value, info);
        stdout.WriteByte((byte)'\n');
    }
}
