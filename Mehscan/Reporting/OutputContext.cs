using AstGrep;
using System.Text.Json.Serialization;

namespace Mehscan;

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull, WriteIndented = true)]
[JsonSerializable(typeof(Dictionary<string, SourceConfiguration>))]
[JsonSerializable(typeof(Query<List<SourceMatch>>))]
[JsonSerializable(typeof(Query<SourceMatch>))]
[JsonSerializable(typeof(MatchReport))]
[JsonSerializable(typeof(ProvenanceReport))]
[JsonSerializable(typeof(AdvisoryReport))]
[JsonSerializable(typeof(BundleList))]
[JsonSerializable(typeof(BundleDiff))]
[JsonSerializable(typeof(System.Text.Json.Nodes.JsonObject))]
[JsonSerializable(typeof(Query<NativeCallResults>))]
[JsonSerializable(typeof(EvidenceReport))]
[JsonSerializable(typeof(CompilationCommand[]))]
[JsonSerializable(typeof(Query<List<string>>))]
[JsonSerializable(typeof(Query<List<ReferenceGroup>>))]
[JsonSerializable(typeof(Query<FileOutline>))]
[JsonSerializable(typeof(Query<Enclosing>))]
[JsonSerializable(typeof(Query<List<Symbol>>))]
[JsonSerializable(typeof(Query<List<ImportTarget>>))]
[JsonSerializable(typeof(Query<System.Text.Json.Nodes.JsonObject>))]
internal partial class OutputContext : JsonSerializerContext;
