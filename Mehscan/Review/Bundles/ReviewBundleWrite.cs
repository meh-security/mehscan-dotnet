using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private static void WriteRun(string output, JsonObject manifest, List<PackedBundle> requests, string source, string? inventory)
    {
        string destination = Path.GetFullPath(output);
        string parent = Path.GetDirectoryName(destination) ?? throw new InvalidDataException("Expected a review run directory");
        string staging = Path.Combine(parent, ".mehscan-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(staging, "requests"));
        try
        {
            Directory.CreateDirectory(Path.Combine(staging, "responses"));
            var digests = new JsonObject();
            var files = new List<string>();
            foreach (var request in requests)
            {
                string name = Path.Combine("requests", request.Name);
                File.WriteAllText(Path.Combine(staging, name), request.Wire);
                files.Add(name);
                digests[request.Name] = Digest(request.Wire);
            }
            var binding = new JsonObject { ["input_fingerprint"] = inventory, ["source_fingerprint"] = source, ["requests"] = digests };
            JsonOutput.WriteResult(binding, OutputContext.Default.JsonObject, Path.Combine(staging, "input-binding.json"));
            JsonOutput.WriteResult(manifest, OutputContext.Default.JsonObject, Path.Combine(staging, "manifest.json"));
            files.AddRange(["input-binding.json", "manifest.json"]);
            using var mutex = new Mutex(false, "mehscan-run-" + Digest(OperatingSystem.IsWindows() ? destination.ToUpperInvariant() : destination));
            try { mutex.WaitOne(); }
            catch (AbandonedMutexException) { /* The current publisher now owns the mutex. */ }
            try { InstallRun(staging, destination, files); }
            finally { mutex.ReleaseMutex(); }
        }
        finally { if (Directory.Exists(staging)) Directory.Delete(staging, true); }
    }

    private static void InstallRun(string staging, string destination, List<string> files)
    {
        if (!Directory.Exists(destination)) { Directory.Move(staging, destination); return; }
        Directory.CreateDirectory(Path.Combine(destination, "requests"));
        Directory.CreateDirectory(Path.Combine(destination, "responses"));
        var installed = new List<(string Destination, string? Backup)>();
        try
        {
            foreach (string name in files)
            {
                string file = Path.Combine(staging, name), target = Path.Combine(destination, name);
                string? backup = File.Exists(target) ? file + ".bak" : null;
                if (backup == null) File.Move(file, target);
                else File.Replace(file, target, backup);
                installed.Add((target, backup));
            }
        }
        catch
        {
            foreach (var (target, backup) in installed.AsEnumerable().Reverse())
                if (backup == null) File.Delete(target); else File.Move(backup, target, true);
            throw;
        }
    }
}
