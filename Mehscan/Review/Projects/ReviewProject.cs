using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    public static JsonObject BindProject(string root, string directory, string stream, string? journal, string? memory, string? mode, string? deployment = null)
    {
        root = BoundRoot(root);
        directory = BoundRoot(directory);
        bool temporary = TemporaryMemory(mode, memory);
        ProjectReceipt.ValidateLabel(stream, "review stream");
        if (deployment != null) ProjectReceipt.ValidateLabel(deployment, "deployment");
        ProjectReceipt.Outside(root, directory);
        var cache = BoundProjectInventory(root, directory, out var fingerprint);
        var repository = cache["identity_catalog"]!["repository"]!;
        string key = Str(repository["repository_key"])!;
        if (journal == null || memory == null)
        {
            string folder = StateFolder(repository);
            ProjectReceipt.Outside(root, folder);
            journal ??= Path.Combine(folder, "journal");
            memory ??= Path.Combine(folder, "review-memory.turso");
        }
        journal = Path.GetFullPath(journal);
        memory = Path.GetFullPath(memory);
        ProjectReceipt.Outside(root, journal);
        ProjectReceipt.Outside(root, memory);
        var receipt = new JsonObject { ["schema_version"] = 1, ["source_root"] = root, ["inventory"] = directory, ["inventory_fingerprint"] = fingerprint,
            ["repository_key"] = key, ["state_store"] = journal, ["memory_store"] = memory, ["stream"] = stream,
            ["memory"] = new JsonObject { ["reason"] = temporary ? "temporary_mode" : null } };
        if (deployment != null) receipt["deployment"] = deployment;
        string output = Path.Combine(directory, "project-run.json");
        string staged = Path.Combine(directory, ".mehscan-project-" + Guid.NewGuid().ToString("N"));
        try
        {
            JsonOutput.WriteFile(receipt, OutputContext.Default.JsonObject, staged);
            File.Move(staged, output);
        }
        finally { File.Delete(staged); }
        return new() { ["project_run"] = output };
    }

    private static JsonObject BoundProjectInventory(string root, string directory, out string fingerprint)
    {
        var cache = ReadInventoryCache(directory, root, out fingerprint);
        var summary = Read(Path.Combine(directory, "inventory.json"));
        Require(Text(summary, "input_fingerprint") == fingerprint, "Inventory summary does not match cache");
        var repository = cache["identity_catalog"]?["repository"] ?? throw new InvalidDataException("Missing native repository identity");
        string key = Str(repository["repository_key"]) ?? throw new InvalidDataException("Project requires a repository key");
        ValidateLocalFolder(root, key);
        return cache;
    }

    public static JsonObject PrepareProject(string root, string configPath, string output, string? stream, string? baseline, string? artifact,
        string? mode, bool pull, string? baseInventory, string? deployment = null, string? syntaxCachePath = null)
    {
        root = BoundRoot(root);
        Require(Directory.Exists(root), "Project preparation requires a source directory");
        bool temporary = mode switch { null or "persistent" => false, "temporary" => true, _ => throw new ArgumentException("Invalid project memory mode") };
        Require(!temporary || baseline == null, "A baseline requires persistent project memory");
        Require(baseInventory == null || pull && baseline != null && ValidPublishedHash(baseInventory), "--base-inventory requires a fingerprint, --base and --pull true");
        configPath = BoundRoot(configPath);
        ProjectReceipt.Outside(root, configPath);
        var configFile = new FileInfo(configPath);
        Require(configFile.Exists && configFile.Length <= 8192, "Project config requires a file of at most 8 KiB");
        var config = Read(configPath);
        Require(config.ValueKind == JsonValueKind.Object && config.EnumerateObject().All(p => p.Name is "repository_key" or "stream" or "remote" or "deployment"), "Invalid project config");
        string key = Text(config, "repository_key");
        string? ConfigString(string name) => !config.TryGetProperty(name, out var v) || v.ValueKind == JsonValueKind.Null ? null :
            v.ValueKind == JsonValueKind.String ? v.GetString() : throw new InvalidDataException("Invalid project config field " + name);
        string? configuredStream = ConfigString("stream"), remote = ConfigString("remote");
        ValidateRepositoryKeys(key, null);
        Require(!IsLocalFolderKey(key), "Project config requires an explicit shared repository key");
        stream ??= configuredStream ?? "imported";
        ProjectReceipt.ValidateLabel(stream, "review stream");
        deployment ??= ConfigString("deployment");
        if (deployment != null) ProjectReceipt.ValidateLabel(deployment, "deployment");
        if (artifact != null) ProjectReceipt.ValidateLabel(artifact, "artifact label");
        if (remote != null) ValidateRemote(remote);
        Require(!pull || remote != null, "Pull requires a remote in the project config");
        Require(!output.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Contains(".."), "Project output paths must omit parent traversal");
        output = Path.GetFullPath(output);
        ProjectReceipt.Outside(root, output);
        Require(ChangedPaths.Kind(output) == PathKind.Missing, "Project output must be a new directory");
        var syntax = CsharpSyntaxCache.Open(root, syntaxCachePath, output);
        string parent = Path.GetDirectoryName(output) ?? throw new InvalidDataException("Project output requires a parent directory");
        Directory.CreateDirectory(parent);
        ProjectReceipt.Outside(root, parent);
        string staged = Path.Combine(parent, ".mehscan-project-" + Guid.NewGuid().ToString("N"));
        PrivateDirectory(staged);
        try
        {
            var cache = InitialInventory(root, false, null, key, null, out _, syntax: syntax);
            string input = InventoryFingerprint(cache);
            var snapshot = CaptureSources(root, cache, input);
            string folder = StateFolder(snapshot.Repository);
            ProjectReceipt.Outside(root, folder);
            string journal = Path.Combine(folder, "journal"), store = Path.Combine(folder, "review-memory.turso");
            ProjectReceipt.Outside(root, journal);
            JsonObject memory;
            if (temporary) memory = new() { ["status"] = "skipped", ["reason"] = "temporary_mode" };
            else
            {
                try
                {
                    CheckStore(root, store);
                    memory = new() { ["status"] = "captured", ["capture"] = SaveSnapshot(root, store, snapshot, baseline) };
                }
                catch (Exception ex) when (baseline == null && ex is IOException or InvalidDataException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
                {
                    memory = new() { ["status"] = "unavailable", ["reason"] = ex.Message };
                }
            }
            var project = new JsonObject { ["schema_version"] = 1, ["source_root"] = root, ["inventory"] = output, ["inventory_fingerprint"] = input,
                ["repository_key"] = key, ["stream"] = stream, ["state_store"] = journal, ["memory_store"] = store, ["memory"] = new JsonObject { ["reason"] = Copy(memory["reason"]) } };
            if (deployment != null) project["deployment"] = deployment;
            var receipt = (JsonObject)project.DeepClone();
            receipt["memory"] = memory;
            if (syntax != null) receipt["syntax_cache"] = syntax.Summary();
            receipt["project_run"] = Path.Combine(output, "project-run.json");
            receipt["artifact"] = artifact;
            receipt["snapshot"] = snapshot.Id;
            receipt["upstream"] = null;
            if (remote != null)
            {
                string replica = Path.Combine(folder, "replicas", Digest(WireJson(JsonValue.Create(remote)!)), "publications.turso");
                ProjectReceipt.Outside(root, replica);
                var sync = pull ? PullProjectContext(root, Path.Combine(Path.GetDirectoryName(replica)!, "context.turso"), remote, key,
                    snapshot, stream, baseline, baseInventory) : new JsonObject { ["status"] = "configured" };
                receipt["upstream"] = new JsonObject { ["remote"] = remote, ["replica"] = replica, ["sync"] = sync };
            }
            WriteNewInventory(staged, root, cache, input, allowExisting: true);
            JsonOutput.WriteFile(project, OutputContext.Default.JsonObject, Path.Combine(staged, "project-run.json"));
            JsonOutput.WriteFile(receipt, OutputContext.Default.JsonObject, Path.Combine(staged, "project.json"));
            Directory.Move(staged, output);
            return receipt;
        }
        finally { if (Directory.Exists(staged)) Directory.Delete(staged, true); }
    }

    private static void ValidateRemote(string remote)
    {
        int sep = remote.IndexOf("://", StringComparison.Ordinal);
        if (sep < 1) throw new InvalidDataException("Invalid project remote");
        string scheme = remote[..sep], host = remote[(sep + 3)..].Split('/')[0];
        bool local = scheme == "http" && host.Split(':')[0] is "127.0.0.1" or "localhost";
        Require(host.Length > 0 && (local || scheme is "https" or "turso") &&
            !remote.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c is '@' or '?' or '#' or '\\'), "Invalid project remote");
    }

    private const string LocalFolderPrefix = "mehscan-local-folder:v1:";
    private static bool IsLocalFolderKey(string key) => key.StartsWith(LocalFolderPrefix, StringComparison.Ordinal) && key.Length == LocalFolderPrefix.Length + 64 &&
        key.AsSpan(LocalFolderPrefix.Length).IndexOfAnyExcept("0123456789abcdefABCDEF") < 0;

    private static void ValidateLocalFolder(string root, string key)
    {
        if (IsLocalFolderKey(key)) Require(key == LocalFolderPrefix + Digest(BoundRoot(root)), "Local inventory belongs to a different source folder");
    }

    private static string StateFolder(JsonNode repository) => Path.Combine(StateHome(), "repositories", Digest(WireJson(repository)));

    private static string StateHome()
    {
        if (Environment.GetEnvironmentVariable("MEHSCAN_STATE_HOME") is {} configured)
            return Path.IsPathFullyQualified(configured) ? configured : throw new ArgumentException("MEHSCAN_STATE_HOME requires an absolute directory");
        string? platform = OperatingSystem.IsWindows() ? Environment.GetEnvironmentVariable("LOCALAPPDATA") :
            OperatingSystem.IsMacOS() ? null : Environment.GetEnvironmentVariable("XDG_STATE_HOME");
        if (platform != null && Path.IsPathFullyQualified(platform)) return Path.Combine(platform, "mehscan");
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!Path.IsPathFullyQualified(home)) throw new InvalidDataException("No local state home is available");
        return Path.Combine(home, OperatingSystem.IsWindows() ? "AppData/Local" : OperatingSystem.IsMacOS() ? "Library/Application Support" : ".local/state", "mehscan");
    }
}
