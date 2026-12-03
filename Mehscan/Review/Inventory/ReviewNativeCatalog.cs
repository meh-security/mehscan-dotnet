using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private const string CallArgumentIdentity = "mehscanCallArgument/v1";

    private static JsonObject SourceCatalog(string root, IEnumerable<SourceFile> files, string? key, string? sourceKey, out string fingerprint)
    {
        ValidateRepositoryKeys(key, sourceKey);
        string prefix = GitChanges.RepositoryPrefix(root);
        var repository = new JsonObject { ["path_prefix"] = prefix };
        if (key != null) repository["repository_key"] = key;
        if (sourceKey != null) repository["source_repository_key"] = sourceKey;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("mehscan-review-sources/v1\0"u8);
        fingerprint = RepositoryFingerprint(files, hash);
        return new() { ["schema_version"] = "1", ["repository"] = repository, ["assessment_context"] = new JsonObject { ["kind"] = "source_only", ["source_boundary"] = prefix },
            ["source_fingerprint"] = "review-sources-v1-" + Convert.ToHexStringLower(hash.GetHashAndReset()), ["subjects"] = new JsonObject() };

    }

    private static void ValidateRepositoryKeys(string? key, string? sourceKey)
    {
        foreach (string value in new[] { key, sourceKey }.OfType<string>())
            Require(value.Length > 0 && value.Trim() == value && Encoding.UTF8.GetByteCount(value) <= 512 && !value.Any(char.IsControl) &&
                !value.Contains("://", StringComparison.Ordinal) && !value.Contains('@') && !Path.IsPathFullyQualified(value), "Invalid identity repository key");
    }

    private static bool HasCallArgumentIdentity(JsonNode? subject) =>
        subject?["relationship_scope"]?["source"] is {} source &&
        Words(source, "structural_context").Any(value => value.StartsWith(CallArgumentIdentity + ":", StringComparison.Ordinal));

    private static JsonObject PathSubject(JsonObject catalog, JsonObject candidate, Func<string, ReviewOperationIdentity> index, bool bindCallArgument)
    {
        var sink = candidate["sink"]!.AsObject();
        var subject = QuestionSubject(index(Str(sink["location"]!["path"])!), catalog, sink);
        var producer = candidate["source"]!;
        var loc = producer["location"]!.Deserialize(OutputContext.Default.Location)!;
        var origin = index(loc.Path);
        var (operation, stable, ambiguous) = origin.For(loc, Str(producer["enclosing_symbol"]), Str(catalog["repository"]!["path_prefix"])!);
        if (bindCallArgument && stable && Str(subject["continuity"]) is ("structural" or "unscoped") &&
            Str(sink["location"]!["path"]) == loc.Path &&
            origin.CallArgumentPosition(loc, sink["location"]!.Deserialize(OutputContext.Default.Location)!) is int position)
        {
            // The argument slot of a structural call identifies this use, even
            // when the same expression also occurs elsewhere in the scope.
            string argument = IdentityHash(CallArgumentIdentity,
                new JsonArray(Copy(subject["occurrence"]!["operation"]), (JsonNode)position));
            operation["structural_context"]!.AsArray().Add((JsonNode)argument);
            ambiguous = false;
        }
        subject["source_anchor_id"] = Copy(producer["id"]);
        subject["relationship_scope"] = new JsonObject { ["kind"] = "source_to_operation", ["source"] = operation,
            ["source_rule"] = Copy(producer["rule_id"]), ["source_role"] = DebugLabel(Str(producer["capability"])!), ["source_snapshot"] = stable && !ambiguous ? null : Copy(producer["id"]) };
        if ((!stable || ambiguous) && Str(subject["continuity"]) != "ambiguous") subject["continuity"] = "snapshot_bound";
        return subject;
    }

    private static void Disambiguate(JsonObject catalog)
    {
        var subjects = catalog["subjects"]!.AsObject().Select(p => p.Value!.AsObject()).ToArray();
        var duplicateSinks = subjects.GroupBy(s => Str(s["occurrence_key"])!).Where(g => g.Select(s => Str(s["anchor_id"])).Distinct().Skip(1).Any()).Select(g => g.Key).ToHashSet();
        var duplicateSources = subjects.Where(s => s["source_anchor_id"] != null).GroupBy(ProducerKey)
            .Where(g => g.Select(s => Str(s["source_anchor_id"])).Distinct().Skip(1).Any()).SelectMany(g => g).ToHashSet();
        foreach (var subject in subjects)
        {
            if (duplicateSinks.Contains(Str(subject["occurrence_key"])!))
            {
                subject["continuity"] = "ambiguous";
                subject["occurrence"]!["snapshot_discriminator"] = $"{catalog["source_fingerprint"]}:{subject["anchor_id"]}";
            }
            if (duplicateSources.Contains(subject))
            {
                subject["relationship_scope"]!["source_snapshot"] = $"{catalog["source_fingerprint"]}:{subject["source_anchor_id"]}";
                if (Str(subject["continuity"]) != "ambiguous") subject["continuity"] = "snapshot_bound";
            }
            string key = IdentityHash("mehscanFinding/v2", subject["occurrence"]!);
            subject["occurrence_key"] = key;
            subject["subject_key"] = IdentityHash("mehscanSubject/v1", new JsonArray((JsonNode)key, Copy(subject["relationship_scope"])));
        }

        static string ProducerKey(JsonObject s)
        {
            var r = s["relationship_scope"]!;
            return IdentityHash("producer-site/v1", new JsonArray(Copy(r["source"]), Copy(r["source_rule"]), Copy(r["source_role"])));
        }
    }
}
