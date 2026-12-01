namespace Mehscan.Turso.Tests;

internal sealed class TestDirectory : IDisposable
{
    public string Root { get; } = Directory.CreateTempSubdirectory("mehscan-turso-test-").FullName;

    public void Dispose() => Directory.Delete(Root, recursive: true);
}
