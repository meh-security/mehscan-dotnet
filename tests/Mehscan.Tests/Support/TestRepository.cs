using System.Text.Json.Nodes;

namespace Mehscan.Testing;

internal sealed class TestRepository : IDisposable
{
    public string Root { get; } = ChangedPaths.Resolve(Directory.CreateTempSubdirectory("mehscan-test-").FullName);

    public Repository Repository => new(Root);

    public string Write(string relativePath, string content)
    {
        string path = Path.Combine(Root, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
        return path;
    }

    public EvidenceReport Evidence(ChangeRequest? changes = null, int workers = 1, bool includeTests = false) =>
        Scanner.Evidence(Repository, includeTests, workers, changes);

    public JsonObject Scan(ChangeRequest? changes = null, int workers = 1, bool includeTests = false) =>
        ScanReport.Read(Repository, includeTests, workers, changes);

    public JsonObject Reviews(int limit = 100, int offset = 0, int context = 6) =>
        ReviewBundles.BuildJobs(Root, limit, offset, context, false, null, null, false);

    public ChangeRequest Changes(string mode, params ChangedFile[] changed) =>
        new(ChangedSnapshot.Bind(Root, changed, null), mode);

    public void Dispose() => Directory.Delete(Root, recursive: true);
}
