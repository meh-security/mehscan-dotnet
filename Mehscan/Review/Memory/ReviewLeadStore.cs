using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private const int MaxIntakeBytes = 32 * 1024 * 1024;

    internal static JsonObject LeadOperation(string root, string inventory, string? store, string? sarif, string? artifact)
    {
        root = BoundRoot(root);
        var cache = BoundProjectInventory(root, inventory, out var fingerprint);
        var snapshot = CaptureSources(root, cache, fingerprint);
        var sources = new IntakeSources(root, snapshot);
        byte[]? original = sarif == null ? null : ReadIntakeBytes(sarif, "SARIF input", MaxIntakeBytes);
        var report = original == null ? null : ProjectSarif(original, snapshot, sources);
        using var guard = LockKnowledgeStore(root, snapshot.Repository, ref store);
        CheckStore(root, store!);
        if (sarif == null && !File.Exists(store))
        {
            Require(artifact == null, "Unknown SARIF artifact in this repository");
            return new() { ["artifacts"] = new JsonArray() };
        }

        try
        {
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = store, Pooling = false, ForeignKeys = true,
                Mode = sarif == null ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWriteCreate
            }.ToString());
            db.Open();
            using var transaction = db.BeginTransaction(deferred: sarif == null);
            using var cmd = db.CreateCommand();
            cmd.Transaction = transaction;
            SharingBinding(cmd, snapshot.Repository);
            if (report == null) return ListLeadArtifacts(cmd, snapshot, sources, artifact);
            InstallSchema(cmd);
            InstallMemorySql(cmd, "leads");
            Bind(cmd, """
                INSERT INTO review_sarif_artifacts (repository_id, sha256, original, result_count)
                VALUES ($p0, $p1, $bytes, $count) ON CONFLICT(repository_id, sha256) DO NOTHING
                """, snapshot.RepositoryId, Str(report["artifact_sha256"]));
            cmd.Parameters.AddWithValue("$bytes", original!);
            cmd.Parameters.AddWithValue("$count", report["leads"]!.AsArray().Count);
            report["changed"] = cmd.ExecuteNonQuery() != 0;
            transaction.Commit();
            return report;
        }
        catch (SqliteException e) { throw new InvalidDataException($"Local lead database: {e.Message}", e); }
    }

    private static byte[] ReadIntakeBytes(string path, string label, int remaining)
    {
        using var input = File.OpenRead(path);
        long size = input.Length;
        Require(size <= remaining, $"{label} exceeds the remaining intake byte limit");
        byte[] original = new byte[(int)size];
        input.ReadExactly(original);
        Require(input.ReadByte() == -1, $"{label} changed while reading");
        return original;
    }

    private static JsonObject ListLeadArtifacts(SqliteCommand cmd, LocalSnapshot snapshot, IntakeSources sources, string? artifact)
    {
        bool exists = HasMemoryTable(cmd, "review_sarif_artifacts");
        if (artifact != null)
        {
            Require(exists, "Unknown SARIF artifact in this repository");
            Bind(cmd, "SELECT original FROM review_sarif_artifacts WHERE repository_id=$p0 AND sha256=$p1", snapshot.RepositoryId, artifact);
            if (cmd.ExecuteScalar() is not byte[] original) throw new InvalidDataException("Unknown SARIF artifact in this repository");
            var report = ProjectSarif(original, snapshot, sources);
            Require(Str(report["artifact_sha256"]) == artifact, "Stored SARIF artifact no longer matches its digest");
            return report;
        }

        var artifacts = new JsonArray();
        if (exists)
        {
            Bind(cmd, "SELECT sha256, result_count FROM review_sarif_artifacts WHERE repository_id=$p0 ORDER BY sha256", snapshot.RepositoryId);
            using var rows = cmd.ExecuteReader();
            while (rows.Read())
                artifacts.Add((JsonNode)new JsonObject { ["artifact_sha256"] = rows.GetString(0), ["result_count"] = rows.GetInt64(1) });
        }
        return new() { ["artifacts"] = artifacts };
    }

    private static JsonObject ProjectSarif(byte[] original, LocalSnapshot snapshot, IntakeSources sources)
    {
        string digest = Sha256(original);
        using var document = ParseIntake(original);
        var log = document.RootElement;
        Require(log.ValueKind == JsonValueKind.Object && Text(log, "version") == "2.1.0", "Expected SARIF version 2.1.0");
        var runs = new JsonArray();
        var leads = new JsonArray();
        foreach (var run in Typed(log, "runs", JsonValueKind.Array).EnumerateArray())
        {
            Require(run.ValueKind == JsonValueKind.Object, "Invalid SARIF run");
            var driver = Typed(Typed(run, "tool", JsonValueKind.Object), "driver", JsonValueKind.Object);
            string producer = Text(driver, "name");
            Require(!string.IsNullOrWhiteSpace(producer), "Missing SARIF tool name");
            int runIndex = runs.Count;
            string? revision = RunRevision(run);
            runs.Add((JsonNode)new JsonObject
            {
                ["producer"] = producer, ["producer_version"] = Field(driver, "version"),
                ["producer_semantic_version"] = Field(driver, "semanticVersion"),
                ["version_control_provenance"] = Field(run, "versionControlProvenance")
            });
            int resultIndex = 0;
            if (run.TryGetProperty("results", out var results))
            {
                Require(results.ValueKind == JsonValueKind.Array, "Invalid SARIF results");
                foreach (var result in results.EnumerateArray())
                {
                    Require(result.ValueKind == JsonValueKind.Object, "Invalid SARIF result");
                    Typed(result, "message", JsonValueKind.Object);
                    string locator = FormattableString.Invariant($"/runs/{runIndex}/results/{resultIndex++}");
                    var bindings = new JsonArray();
                    int bound = 0;
                    foreach (string role in new[] { "locations", "relatedLocations" })
                    {
                        if (!result.TryGetProperty(role, out var locations) || locations.ValueKind != JsonValueKind.Array) continue;
                        int index = 0;
                        foreach (var location in locations.EnumerateArray())
                        {
                            var binding = BindSarifLocation(run, location, revision, sources);
                            binding["locator"] = FormattableString.Invariant($"{locator}/{role}/{index++}");
                            if (Str(binding["status"]) == "bound") bound++;
                            bindings.Add((JsonNode)binding);
                        }
                    }
                    leads.Add((JsonNode)new JsonObject
                    {
                        ["origin_id"] = MemoryHash("review-sarif-origin/v1", snapshot.RepositoryId, digest, locator),
                        ["locator"] = locator, ["run_index"] = runIndex,
                        ["source_binding"] = bound == 0 ? "unbound" : bound == bindings.Count ? "bound" : "partial",
                        ["location_bindings"] = bindings,
                        ["result"] = JsonNode.Parse(result.GetRawText())
                    });
                }
            }
        }
        return new() { ["schema_version"] = 1, ["artifact_sha256"] = digest, ["repository_id"] = snapshot.RepositoryId,
            ["source_fingerprint"] = snapshot.Source, ["runs"] = runs, ["leads"] = leads };

        static JsonNode? Field(JsonElement obj, string key) => obj.TryGetProperty(key, out var value) ? JsonNode.Parse(value.GetRawText()) : null;
    }

    private static JsonDocument ParseIntake(ReadOnlyMemory<byte> json)
    {
        if (json.Span.StartsWith("\uFEFF"u8)) json = json[3..];
        return JsonDocument.Parse(json, new JsonDocumentOptions { AllowDuplicateProperties = false });
    }

    private static JsonElement OptionalField(JsonElement row, string name) =>
        row.ValueKind == JsonValueKind.Object && row.TryGetProperty(name, out var value) ? value : default;

    private static string? OptionalText(JsonElement row, string name) =>
        OptionalField(row, name) is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;

    private static string? RunRevision(JsonElement run)
    {
        var provenance = OptionalField(run, "versionControlProvenance");
        if (provenance.ValueKind != JsonValueKind.Array || provenance.GetArrayLength() != 1) return null;
        var mappedTo = OptionalField(provenance[0], "mappedTo");
        if (mappedTo.ValueKind != JsonValueKind.Undefined &&
            (!SarifLocationStrings(mappedTo) || mappedTo.ValueKind != JsonValueKind.Object ||
             OptionalText(mappedTo, "uri") is not (null or "." or "./") ||
             OptionalText(mappedTo, "uriBaseId") is {} baseId && !RootUriBase(run, baseId) ||
             OptionalField(mappedTo, "index").ValueKind != JsonValueKind.Undefined)) return null;
        return OptionalText(provenance[0], "revisionId");
    }

    private static JsonObject BindSarifLocation(JsonElement run, JsonElement location, string? revision, IntakeSources sources)
    {
        static JsonObject Unbound(string reason) => new() { ["status"] = "unbound", ["reason"] = reason };
        if (revision == null) return Unbound("missing_or_ambiguous_revision");
        if (!sources.Matches(revision)) return Unbound("revision_mismatch");

        var physical = OptionalField(location, "physicalLocation");
        var artifact = OptionalField(physical, "artifactLocation");
        if (!SarifLocationStrings(artifact)) return Unbound("invalid_artifact_location");
        string? uri = OptionalText(artifact, "uri");
        string? baseId = OptionalText(artifact, "uriBaseId");
        var index = OptionalField(artifact, "index");
        if (index.ValueKind != JsonValueKind.Undefined)
        {
            var artifacts = OptionalField(run, "artifacts");
            if (index.ValueKind != JsonValueKind.Number || !index.TryGetInt32(out int i) ||
                artifacts.ValueKind != JsonValueKind.Array || i < 0 || i >= artifacts.GetArrayLength())
                return Unbound("unresolved_artifact_index");
            var referenced = OptionalField(artifacts[i], "location");
            if (!SarifLocationStrings(referenced)) return Unbound("invalid_artifact_location");
            string? indexedUri = OptionalText(referenced, "uri");
            string? indexedBase = OptionalText(referenced, "uriBaseId");
            if (uri != null && indexedUri != null && uri != indexedUri || baseId != null && indexedBase != null && baseId != indexedBase)
                return Unbound("conflicting_artifact_index");
            uri ??= indexedUri;
            baseId ??= indexedBase;
        }
        if (baseId != null && !RootUriBase(run, baseId)) return Unbound("unresolved_uri_base");
        if (uri == null || !Uri.IsWellFormedUriString(uri, UriKind.Relative) || uri.Contains('#') || uri.Contains('?') || !RelativeArtifactPath(uri))
            return Unbound("invalid_or_outside_path");
        string path = Uri.UnescapeDataString(uri);
        if (!RelativeArtifactPath(path)) return Unbound("invalid_or_outside_path");
        if (sources.FileAt(revision, path) is not { } file) return Unbound("file_not_verified");

        var result = new JsonObject { ["status"] = "bound", ["path"] = path, ["sha256"] = file.Digest, ["source_revision"] = revision };
        var region = OptionalField(physical, "region");
        if (region.ValueKind != JsonValueKind.Undefined)
        {
            var start = OptionalField(region, "startLine");
            var end = OptionalField(region, "endLine");
            if (start.ValueKind != JsonValueKind.Number || !start.TryGetInt32(out int first) || first < 1 || first > file.Lines)
                return Unbound("unverified_line_range");
            int last = first;
            if (end.ValueKind != JsonValueKind.Undefined &&
                (end.ValueKind != JsonValueKind.Number || !end.TryGetInt32(out last) || last < first || last > file.Lines))
                return Unbound("unverified_line_range");
            result["first_line"] = first;
            result["last_line"] = last;
        }
        return result;
    }

    private static bool SarifLocationStrings(JsonElement location) =>
        OptionalField(location, "uri").ValueKind is JsonValueKind.String or JsonValueKind.Undefined &&
        OptionalField(location, "uriBaseId").ValueKind is JsonValueKind.String or JsonValueKind.Undefined;

    private static bool RootUriBase(JsonElement run, string baseId)
    {
        var binding = OptionalField(OptionalField(run, "originalUriBaseIds"), baseId);
        return OptionalText(binding, "uri") is "." or "./" &&
            OptionalField(binding, "uriBaseId").ValueKind == JsonValueKind.Undefined &&
            OptionalField(binding, "index").ValueKind == JsonValueKind.Undefined;
    }
}
