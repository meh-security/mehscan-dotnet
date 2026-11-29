using Mehscan.Testing;

namespace Mehscan.Cpp.Tests;

public sealed class CppScanTests
{
    [Fact]
    public void UniqueFactoriesTrackAssignmentsAndTemporariesWithoutClaimingAnOuterOwner()
    {
        using var repo = new TestRepository();
        repo.Write("owners.cpp", """
            #include <memory>
            struct Record { Record(int = 0, int = 0); };
            namespace library = ::std;
            auto shared = std::make_unique<Record>();
            struct Session {
                std::unique_ptr<Record> owner;
                void reset() {
                    this->owner = library::make_unique<Record>();
                    auto array = ::std::make_unique<Record [ ]>(2);
                    auto handle = registry.emplace(1, std::make_unique<Record>());
                    auto configured = std::make_unique<Record>(
                        1
            #if defined(EXTRA_FIELDS)
                        , 2
            #endif
                    );
                }
            };
            namespace example {
                namespace std { template<class T> T make_unique(); }
                auto custom = std::make_unique<Record>();
            }
            #define make_unique another_factory
            auto rewritten = std::make_unique<Record>();
            """);

        var report = repo.Evidence();
        var owners = report.Evidence.OfType<CallEvidence>().Where(e => e.RuleId == "cpp-standard-unique-owner").ToArray();
        Assert.Equal(["shared", "this->owner", "array", "std::make_unique<Record>", "configured"], owners.Select(e => e.Captures["owner"].Text));
        Assert.Equal("array", owners[2].Captures["owner_family"].Text);
        var temporary = owners[3];
        Assert.Equal("std::make_unique<Record>()", temporary.Captures["owner_declaration"].Text);
        Assert.Equal(5, report.SecurityPaths!.Length);
        Assert.All(report.SecurityPaths, path => Assert.Equal("protected", path.State));
    }

    [Fact]
    public void FileStreamsCaptureThePathAndEffectiveOpenMode()
    {
        using var repo = new TestRepository();
        repo.Write("files.cpp", """
            #include <fstream>
            namespace streams = ::std;
            using streams::ifstream;
            using Reader = streams::ifstream;
            void open_files(const char *config, const char *backup, streams::ios::openmode flags) {
                ifstream input(config), spare{backup};
                Reader binary(config, (streams::ios::in | std::ios_base::binary));
                std::ofstream output{"result", flags};
                std::fstream both(config);
                std::fstream append{backup, std::ios::in | std::ios::app};
                std::fstream dynamic(config, flags);
            }
            """);

        var opens = repo.Evidence().Evidence.OfType<CallEvidence>().ToArray();
        Assert.Equal([
            ("config", "filesystem_read", "default:read"),
            ("backup", "filesystem_read", "default:read"),
            ("config", "filesystem_read", "read:(streams::ios::in | std::ios_base::binary)"),
            ("\"result\"", "filesystem_write", "write:flags"),
            ("config", "filesystem_write", "default:write"),
            ("backup", "filesystem_write", "write:std::ios::in | std::ios::app"),
            ("config", "filesystem_read", "unresolved:flags")], opens.Select(open =>
                (open.Captures["path"].Text, open.Capability, Assert.Single(open.OperandFacts!).Value)));
        Assert.All(opens, open => Assert.Equal(3, open.Provenance.RuleVersion));
        Assert.Equal(["effective_mode_and_successful_open"], Assert.Single(opens[^1].OperandFacts!).RemainingChecks);
    }

    [Fact]
    public void StreamDeclarationsRequireAStandardTypeAndAPathOperand()
    {
        using var repo = new TestRepository();
        using var output = new TestRepository();
        repo.Write("files.cpp", """
            #include <fstream>
            #include <utility>
            using PathType = const char *;
            typedef std::ifstream *ReaderPointer;
            std::ifstream prototype(PathType);
            namespace example {
                namespace std { struct ifstream { ifstream(const char *); }; }
                void open_files() {
                    std::ifstream custom{"custom"};
                    ::std::ifstream reader{"real"};
                    ::std::ifstream moved{::std::move(reader)};
                    ReaderPointer pointer{nullptr};
                }
            }
            """);

        var open = Assert.Single(repo.Evidence().Evidence.OfType<CallEvidence>());
        Assert.Equal("\"real\"", open.Captures["path"].Text);
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(repo.Root, inventory, false, null, null, null, out _);
        Assert.Empty(ReviewBundles.InventoryList(inventory, new(Selection: "value"))["entries"]!.AsArray());
        Assert.Empty(ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive"))["entries"]!.AsArray());
    }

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
