using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Mehscan.Reporting;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static JsonObject SupplyProjectOptions(string command, Dictionary<string, string> options, string path)
    {
        var project = ProjectReceipt.Resolve(path);
        void Supply(string option, string field) => Require(options.TryAdd(option, Str(project[field])!), $"Project run already supplies {option}");
        Supply("--store", "state_store");
        Supply("--stream", "stream");
        if (command == "state-release") Supply("--repository-key", "repository_key");
        else Supply("--inventory", "inventory");
        if (command is not ("state-status" or "state-history" or "state-release")) Supply("--source-root", "source_root");
        Require(!options.ContainsKey("--deployment"), "Project run already supplies the deployment scope");
        if (project["deployment"] != null) Supply("--deployment", "deployment");
        if (command == "state-end" && options.TryGetValue("--repository-key", out var key))
            Require(key == Str(project["repository_key"]), "Repository key differs from project run");
        if (command is "state-plan" or "state-record" or "state-end" or "state-work" or "state-allocate" or "state-model-checkpoint")
        {
            if (Str(project["memory"]?["reason"]) == "temporary_mode")
                Require(options.TryAdd("--memory-mode", "temporary"), "Project run already supplies the memory mode");
            else Supply("--memory-store", "memory_store");
        }
        return project;
    }

    private sealed class ManualAdmission(string directory) : IDisposable
    {
        internal string Run => Path.Combine(directory, "run");
        private bool moved;

        internal static ManualAdmission Stage(string store, string root, string run)
        {
            string parent = Path.Combine(store, "manual-admissions");
            ProjectReceipt.Outside(root, parent);
            string source = BoundRoot(run);
            ProjectReceipt.Outside(root, source);
            var stage = new ManualAdmission(Path.Combine(parent, ".stage-" + Guid.NewGuid().ToString("N")));
            try
            {
                PrivateDirectory(parent);
                PrivateDirectory(stage.Run);
                Directory.CreateDirectory(Path.Combine(stage.Run, "requests"));
                Directory.CreateDirectory(Path.Combine(stage.Run, "responses"));
                void CopyFile(string relative)
                {
                    string path = ChangedPaths.Resolve(Path.Combine(source, relative));
                    ChangedPaths.Relative(source, path);
                    Require(ChangedPaths.Kind(path) == PathKind.File, "Expected a regular manual bundle file");
                    File.Copy(path, Path.Combine(stage.Run, relative));
                }
                CopyFile("manifest.json");
                var manifest = Read(Path.Combine(stage.Run, "manifest.json"));
                if (manifest.TryGetProperty("impact_scope", out var scope) && scope.ValueKind != JsonValueKind.Null) CopyFile("input-binding.json");
                foreach (var entry in Array(manifest, "bundles"))
                {
                    string name = Text(entry, "filename");
                    Require(name.Length > 0 && name is not ("." or "..") && name == Path.GetFileName(name), "Invalid manual bundle filename");
                    CopyFile(Path.Combine("requests", name));
                    string response = Path.Combine("responses", name);
                    if (File.Exists(Path.Combine(source, response))) CopyFile(response);
                }
                return stage;
            }
            catch { stage.Dispose(); throw; }
        }

        private static string FileHash(string path)
        {
            using var input = File.OpenRead(path);
            return Convert.ToHexStringLower(SHA256.HashData(input));
        }

        internal void Seal(JsonObject project, ulong generation, JsonObject report)
        {
            string findings = Path.Combine(directory, "findings.json");
            File.WriteAllText(findings, WireJson(report, pretty: true));
            project["admitted_report"] = new JsonObject { ["generation"] = generation, ["findings_sha256"] = FileHash(findings) };
            project["report_manifest_sha256"] = FileHash(Path.Combine(Run, "manifest.json"));
            var receipt = Pick(project, "schema_version", "source_root", "inventory", "inventory_fingerprint", "report_manifest_sha256",
                "admitted_report", "repository_key", "state_store", "memory_store", "stream", "memory", "deployment");
            File.WriteAllText(Path.Combine(directory, "project-run.json"), WireJson(receipt, pretty: true));
        }

        internal static void CheckFindings(string projectPath, JsonObject project)
        {
            string path = Path.Combine(Path.GetDirectoryName(ChangedPaths.Resolve(Path.GetFullPath(projectPath)))!, "findings.json");
            ProjectReceipt.Outside(Str(project["source_root"])!, path);
            Require(FileHash(path) == Str(project["admitted_report"]!["findings_sha256"]), "Findings differ from the admitted report");
        }

        internal string Publish(ulong sequence, JsonObject project, JsonNode? work)
        {
            if (work != null) File.WriteAllText(Path.Combine(directory, "work.json"), WireJson(work, pretty: true));
            string destination = Path.Combine(Path.GetDirectoryName(directory)!, sequence.ToString(CultureInfo.InvariantCulture));
            string path = Path.Combine(destination, "project-run.json");
            try { Directory.Move(directory, destination); moved = true; }
            catch (IOException) when (File.Exists(path))
            {
                Require(FileHash(path) == FileHash(Path.Combine(directory, "project-run.json")), "Published project run differs from this recording");
                ProjectReceipt.Open(path);
                CheckFindings(path, project);
            }
            return path;
        }

        public void Dispose()
        {
            if (!moved && Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }
}
