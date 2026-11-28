using Mehscan.Testing;

namespace Mehscan.Cpp.Tests;

public sealed class CppScanTests
{
    [Fact]
    public void NativeCoverageDistinguishesPreprocessorAvailabilityFromReachability()
    {
        using var repo = new TestRepository();
        repo.Write("format.c", """
            #include <stdio.h>
            void describe(void) {
                printf("%s", "example");
            #if 0
                printf("%d", 7);
            #endif
                return;
                printf("%s", "unreachable");
            }
            """);

        var report = repo.Evidence();
        Assert.Collection(report.Evidence.OfType<CallEvidence>(),
            first =>
            {
                Assert.Equal("c-format-string-output", first.RuleId);
                Assert.Equal("always", first.Availability.State);
                Assert.Equal("reachable", first.Reachability.State);
                Assert.Equal("\"%s\"", first.Captures["format"].Text);
            },
            excluded =>
            {
                Assert.Equal("excluded", excluded.Availability.State);
                Assert.Equal("0", excluded.Availability.Condition);
                Assert.Equal("7", excluded.Captures["arguments"].Text);
            },
            afterReturn =>
            {
                Assert.Equal("always", afterReturn.Availability.State);
                Assert.Equal("unreachable", afterReturn.Reachability.State);
                Assert.Equal("after_return", afterReturn.Reachability.Reason);
            });
    }

    [Fact]
    public void KnownBufferCapacityAndFinalTerminatorLinkToTheirCopy()
    {
        using var repo = new TestRepository();
        repo.Write("label.cpp", """
            #include <cstring>
            void label() {
                char out[16];
                std::strncpy(out, "ready", 5);
                out[15] = '\0';
            }
            """);

        var report = repo.Evidence(repo.Changes("full", new ChangedFile("label.cpp", "modified", ChangedLines: [new(5, 5)])));
        var evidence = report.Evidence.OfType<CallEvidence>().ToArray();
        var copy = Assert.Single(evidence, e => e.RuleId == "cpp-native-buffer-write");
        var termination = Assert.Single(evidence, e => e.RuleId == "c-family-local-string-termination");
        Assert.Equal("16", copy.Captures["capacity"].Text);
        Assert.Equal("5", copy.Captures["size"].Text);
        Assert.Equal(4, copy.Location.Start.Line);
        Assert.Equal(5, termination.Location.Start.Line);
        Assert.Contains(copy.Id, termination.RelatedEvidence!);
    }

    [Fact]
    public void NativeCallQueryReportsArgumentRangesAndEnclosingFunction()
    {
        using var repo = new TestRepository();
        repo.Write("catalog.cpp", """
            namespace Catalog {
                void display(int record, int mode);
                void annotate() { display(12, 3); }
            }
            """);

        var query = NativeCallSites.Find(repo.Repository, "display", path: null, limit: 10);
        var call = Assert.Single(query.Results.Matches);
        Assert.Equal("display", call.Callee);
        Assert.Equal("annotate", call.Enclosing!.Name);
        Assert.Equal(["12", "3"], call.Arguments.Select(a => a.Text));
        Assert.All(call.Arguments, a => Assert.Equal(3, a.Location.Start.Line));
        Assert.False(query.Truncated);
    }

    [Fact]
    public void WrongArityDoesNotProduceNativeBufferEvidence()
    {
        using var repo = new TestRepository();
        repo.Write("catalog.c", "void memcpy(int token) {} void work(void) { memcpy(3); }");

        var report = repo.Evidence();
        Assert.Equal("scanned", Assert.Single(report.Coverage).Status);
        Assert.Empty(report.Evidence);
    }
}
