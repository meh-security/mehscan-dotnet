using Mehscan.Testing;

namespace Mehscan.Core.Tests;

public sealed class RepositoryScopeTests
{
    [Fact]
    public void QueryPathNormalizationFollowsTheLookupMode()
    {
        using var repo = new TestRepository();
        const string file = "src/catalog.js";
        repo.Write(file, "export const catalogue = 1;");
        var repository = repo.Repository;
        var navigation = new JavaScriptNavigation(repository);

        const string backslashPath = @".\.\src\catalog.js";
        Assert.Equal(file, Assert.Single(repository.Discover(backslashPath)).Relative);
        Assert.Equal(file, Assert.Single(repository.Discover(prefix: @".\src\")).Relative);
        Assert.Equal(file, Assert.Single(repository.DiscoverTextScope(backslashPath, [])).Relative);
        Assert.Equal(file, (string?)navigation.ExportTarget(backslashPath, "catalogue").Results["candidate"]?["path"]);

        const string extraSlash = ".//src/catalog.js";
        Assert.Equal("File '/src/catalog.js' was not found under the scan root",
            Assert.Throws<IOException>(() => repository.Discover(extraSlash)).Message);
        Assert.Equal(file, Assert.Single(repository.DiscoverTextScope(extraSlash, [])).Relative);
        Assert.Equal("Query path must stay inside the scan root",
            Assert.Throws<ArgumentException>(() => navigation.ImportTargets(extraSlash)).Message);
    }

    [Theory]
    [InlineData("/src/catalog.js")]
    [InlineData(@"\src\catalog.js")]
    [InlineData(@"C:\src\catalog.js")]
    [InlineData("C:src/catalog.js")]
    [InlineData(@"\\host\share\catalog.js")]
    [InlineData("src/../catalog.js")]
    [InlineData(@"src\..\catalog.js")]
    public void QueryLookupsRejectRootedPathsAndParentSegments(string path)
    {
        using var repo = new TestRepository();
        repo.Write("src/catalog.js", "export const catalogue = 1;");
        var repository = repo.Repository;
        var navigation = new JavaScriptNavigation(repository);
        const string message = "Query path must stay inside the scan root";

        Assert.Equal(message, Assert.Throws<ArgumentException>(() => repository.Discover(path)).Message);
        Assert.Equal(message, Assert.Throws<ArgumentException>(() => repository.DiscoverTextScope(path, [])).Message);
        Assert.Equal(message, Assert.Throws<ArgumentException>(() => navigation.ImportTargets(path)).Message);
    }

    [Fact]
    public void FileListsRespectNestedGitExcludesIgnorePrecedenceAndVendorDirectories()
    {
        using var repo = new TestRepository();
        repo.Write(".git/info/exclude", "root-local.js\n");
        repo.Write(".gitignore", "src/kept.js\nparent/\n");
        repo.Write(".ignore", "!src/kept.js\n!parent/child.js\n!vendor/package/dep.js\n");
        repo.Write("src/nested/.git/info/exclude", "nested-local.js\n");
        repo.Write("src/kept.js", "export const keep = 1;");
        repo.Write("src/nested/app.js", "export const app = 1;");
        repo.Write("src/nested/nested-local.js", "export const generated = 1;");
        repo.Write("src/nested/root-local.js", "export const generated = 1;");
        repo.Write("parent/child.js", "export const hidden = 1;");
        repo.Write("vendor/package/dep.js", "export const vendor = 1;");

        string list = repo.Write("selected.txt", """
            src/kept.js
            src/nested/app.js
            src/nested/nested-local.js
            src/nested/root-local.js
            parent/child.js
            vendor/package/dep.js
            """);
        var request = ChangeRequest.Read(repo.Repository, null, list, null, false, "files", "full");
        var scan = repo.Scan(request, includeTests: true);
        Assert.Equal(["src/kept.js", "src/nested/app.js"], scan["coverage"]!["files"]!.AsArray()
            .Where(file => (string?)file?["status"] == "scanned")
            .Select(file => (string?)file?["path"]));
        Assert.Contains(scan["coverage"]!["ignored_subtrees"]!.AsArray(), item => (string?)item == "vendor/");
        Assert.Equal(2, (int?)scan["impact_scope"]?["included_file_count"]);
    }

    [Theory]
    [InlineData("datatables.js", "/* This combined file was created by the DataTables downloader builder: https://datatables.net/download */", "DataTables")]
    [InlineData("jquery-3.7.1.slim.js", "/*! jQuery JavaScript Library v3.7.1\n * https://jquery.com/ */", "jQuery")]
    [InlineData("jdenticon-3.3.0.js", "/** Jdenticon 3.3.0\n * http://jdenticon.com\n * MIT License */", "Jdenticon")]
    public void VendorAssetsRequireAnOpeningBannerAndStayAvailableByExplicitLookup(string name, string banner, string library)
    {
        using var repo = new TestRepository();
        string vendor = $"static/scripts/{name}";
        string application = $"public/scripts/{name}";
        const string code = "export const sample = 1;";
        repo.Write(vendor, banner + "\n" + code);
        repo.Write(application, code + "\n" + banner);

        var scan = repo.Evidence();
        var skipped = Assert.Single(scan.Coverage, file => file.Path == vendor);
        Assert.Equal("ignored", skipped.Status);
        Assert.Contains("vendored " + library + " distribution", skipped.Detail);
        Assert.Contains(scan.Coverage, file => file.Path == application && file.Status == "scanned");
        Assert.Contains(repo.Evidence(includeTests: true).Coverage, file => file.Path == vendor && file.Status == "scanned");
        Assert.Contains(Scanner.Run(repo.Repository, false, 1, null).Files, file => file.Path == vendor && file.Status == "ignored");
        Assert.Contains(code, Queries.Source(repo.Repository, vendor, 1, 8).Results.Text);
    }
}
