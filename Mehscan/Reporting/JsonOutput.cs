using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace Mehscan;

internal static class JsonOutput
{
    internal static void WriteFile<T>(T value, JsonTypeInfo<T> info, string path) =>
        File.WriteAllBytes(path, JsonSerializer.SerializeToUtf8Bytes(value, info));
}
