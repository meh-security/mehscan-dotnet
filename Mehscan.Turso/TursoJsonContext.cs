using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Mehscan.Turso;

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull, WriteIndented = true)]
[JsonSerializable(typeof(JsonObject))]
internal partial class TursoJsonContext : JsonSerializerContext;
