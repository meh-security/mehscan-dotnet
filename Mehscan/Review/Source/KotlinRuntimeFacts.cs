using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject KotlinRuntimeNotes(string path, string root, JsonObject cache, JsonElement summary, out JsonObject binding)
    {
        const int limit = 256 * 1024;
        using var input = File.OpenRead(path);
        Require(input.Length <= limit, "Kotlin runtime observation exceeds the size limit");
        byte[] bytes = new byte[(int)input.Length];
        input.ReadExactly(bytes);
        Require(input.ReadByte() == -1, "Kotlin runtime observation changed during read");
        using var document = JsonDocument.Parse(bytes);
        var data = document.RootElement;
        RuntimeFields(data, "schema_version", "deployment", "build", "observed_at", "source_fingerprint", "observations");
        Require(Text(data, "schema_version") == "1" && Text(data, "source_fingerprint") == Str(cache["source_fingerprint"]),
            "Kotlin runtime observation does not match the reviewed source");
        string deployment = Text(data, "deployment"), build = Text(data, "build"), observed = Text(data, "observed_at");
        Require(RuntimeIdentifier(deployment) && RuntimeIdentifier(build) &&
            DateTimeOffset.TryParseExact(observed, ["yyyy-MM-dd'T'HH:mm:ssK", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK"],
                CultureInfo.InvariantCulture, DateTimeStyles.None, out _) && (observed.EndsWith('Z') || observed.Length > 19 && observed[^6] is '+' or '-'),
            "Kotlin runtime observation requires deployment, build and an offset timestamp");
        var entries = Array(summary, "entries").Select(e => JsonObject.Create(e)!)
            .ToDictionary(e => Str(e["review_id"])!, StringComparer.Ordinal);
        var evidence = Objects(cache["scan"]?["evidence"]).ToDictionary(e => Str(e["id"])!, StringComparer.Ordinal);
        var observations = Array(data, "observations").Take(65).ToArray();
        Require(observations.Length is > 0 and <= 64, "Expected one to 64 Kotlin runtime observations");
        var facts = new JsonArray();
        var reviews = new HashSet<string>(StringComparer.Ordinal);
        var hashes = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var observation in observations)
        {
            string review = Text(observation, "review_id");
            Require(reviews.Add(review) && entries.ContainsKey(review), "Kotlin runtime observation requires a unique review ID from this inventory");
            var entry = entries[review];
            string source = Str(entry["path"])!, rule = Str(entry["rule_id"])!;
            ulong line = Num(entry["line"])!.Value;
            string kind = Text(observation, "kind");
            string declarationPath = Text(observation, "declaration_path");
            ulong declarationLine = Number(observation, "declaration_line");
            string statement;
            if (kind == "ktor_module_loaded")
            {
                RuntimeFields(observation, "review_id", "kind", "source_sha256", "declaration_path", "declaration_line", "declaration_sha256", "module");
                string module = Text(observation, "module");
                var anchor = evidence.GetValueOrDefault(Str(entry["identity"]?["anchor_id"]) ?? "");
                var matches = Objects(anchor?["context"]?["operand_facts"]).Any(f => Matches(f, "kotlin_ktor_module_configuration") && Str(f["value"]) == module);
                Require(rule.StartsWith("kotlin-ktor-", StringComparison.Ordinal) && KotlinKtorConfiguration.ModuleName(module) && matches,
                    "Runtime Ktor module does not match the configured module on this review");
                statement = $"Deployment {deployment} reported loading Ktor module {module} in build {build} at {observed}.";
            }
            else
            {
                RuntimeFields(observation, "review_id", "kind", "source_sha256", "declaration_path", "declaration_line", "declaration_sha256", "option", "enabled");
                string option = Text(observation, "option");
                Require(kind == "spring_method_security" && rule == "framework-authorization-review-marker" &&
                    option is "prePostEnabled" or "securedEnabled" &&
                    observation.TryGetProperty("enabled", out var flag) && flag.ValueKind is JsonValueKind.True or JsonValueKind.False,
                    "Invalid Kotlin method-security observation");
                var guards = evidence.Values.Where(e => Str(e["rule_id"]) == "kotlin-method-authorization" && EvidencePath(e) == source &&
                    Str(e["enclosing_symbol"]) == Str(entry["symbol"]) && Num(e["location"]?["start"]?["line"]) is {} start && start >= line &&
                    start - line <= 16 && Objects(e["context"]?["operand_facts"]).Any(f => Matches(f, "kotlin_spring_method_security") &&
                        Str(f["value"])?.StartsWith(option + " is ", StringComparison.Ordinal) == true)).Take(2).ToArray();
                Require(guards.Length == 1, "Runtime method-security option does not match a unique guard on this review");
                statement = $"Deployment {deployment} reported {option}={observation.GetProperty("enabled").GetRawText()} in build {build} at {observed}.";
            }
            Require(SameHash(source, Text(observation, "source_sha256")) && SameHash(declarationPath, Text(observation, "declaration_sha256")),
                "Kotlin runtime observation source hashes differ from the checkout");
            facts.Add((JsonNode)new JsonObject
            {
                ["contract"] = $"source:{source}:{line}-{line}",
                ["statement"] = statement,
                ["citations"] = new JsonArray(Citation(source, line), Citation(declarationPath, declarationLine)),
                ["remaining_checks"] = JsonStrings(kind == "ktor_module_loaded" ?
                    ["Confirm the specific route registration and its request-time controls."] :
                    ["Confirm the request reaches this operation through the secured bean and the effective decision applies."])
            });

            bool Matches(JsonObject fact, string role) => Str(fact["role"]) == role &&
                Str(fact["location"]?["path"]) == declarationPath && Num(fact["location"]?["start"]?["line"]) == declarationLine;
        }
        binding = new() { ["deployment"] = deployment, ["build"] = build, ["observed_at"] = observed,
            ["artifact_sha256"] = Convert.ToHexStringLower(SHA256.HashData(bytes)), ["reviews"] = JsonStrings(reviews) };
        return new() { ["facts"] = facts };

        bool SameHash(string relative, string expected)
        {
            if (expected.Length != 64 || !expected.All(char.IsAsciiHexDigit)) return false;
            string resolved = ChangedPaths.Resolve(Path.Combine(root, relative));
            ChangedPaths.Relative(root, resolved);
            if (!hashes.TryGetValue(resolved, out var hash))
            {
                using var source = File.OpenRead(resolved);
                hashes.Add(resolved, hash = Convert.ToHexStringLower(SHA256.HashData(source)));
            }
            return string.Equals(hash, expected, StringComparison.OrdinalIgnoreCase);
        }

        static JsonObject Citation(string file, ulong anchor) => new() { ["path"] = file, ["start_line"] = anchor, ["end_line"] = anchor };
    }

    private static void RuntimeFields(JsonElement value, params string[] fields) =>
        Require(value.ValueKind == JsonValueKind.Object && value.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal)
            .SequenceEqual(fields.Order(StringComparer.Ordinal)), "Invalid Kotlin runtime observation fields");

    private static bool RuntimeIdentifier(string value) => value.Length is > 0 and <= 128 &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is ('-' or '_' or '.' or '/' or ':' or '+'));
}
