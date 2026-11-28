using Mehscan.Testing;

namespace Mehscan.Dotnet.Tests;

public sealed class ProjectBindingTests
{
    [Fact]
    public void WcfBindsOnlyTheDeclaredOperationSignatureAcrossFiles()
    {
        using var repo = new TestRepository();
        repo.Write("Contracts/ICatalog.cs", """
            using System.ServiceModel;
            [ServiceContract]
            public interface ICatalog
            {
                [OperationContract]
                string Describe(string label);
                string Localize(string label);
            }
            """);
        repo.Write("Catalog.cs", """
            public class Catalog : ICatalog
            {
                public string Describe(string caption) => caption;
                public string Describe(int count) => count.ToString();
                public string Localize(string caption) => caption;
            }
            """);

        var parameter = Assert.Single(repo.Evidence(workers: 2).Evidence.OfType<DotnetEvidence>(),
            e => e.RuleId == "csharp-wcf-operation-parameter-source");
        Assert.Equal("Catalog.cs", parameter.Location.Path);
        Assert.Equal(3, parameter.Location.Start.Line);
        Assert.Equal("Describe", parameter.EnclosingSymbol);
        Assert.Equal("caption", parameter.Captures!["parameter"].Text);
    }
}
