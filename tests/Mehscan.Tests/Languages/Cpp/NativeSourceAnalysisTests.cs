using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Cpp.Tests;

public sealed class NativeSourceAnalysisTests
{
    [Fact]
    public void CompileProfilesKeepContradictoryTranslationUnitsConditional()
    {
        using var repo = new TestRepository();
        repo.Write("app.c", """
            int system(const char *);
            char *getenv(const char *);
            #if defined(FEATURE) && FEATURE
            void run(void) { system("fixed"); }
            #else
            void run(void) { system(getenv("CONFIG")); }
            #endif
            """);
        const string enabled = """{"directory":".","file":"app.c","command":"unused-compiler -D'FEATURE=1' app.c"}""";
        const string disabled = """{"directory":".","file":"app.c","arguments":["unused-compiler","-U","FEATURE","app.c"]}""";
        repo.Write("compile_commands.json", "[" + enabled + "]");
        var scan = repo.Evidence();
        Assert.Equal(["always", "excluded"], Commands(scan).Select(item => item.Availability.State));
        Assert.Empty(scan.SecurityPaths ?? []);

        repo.Write("compile_commands.json", "[" + disabled + "]");
        scan = repo.Evidence();
        Assert.Equal(["excluded", "always"], Commands(scan).Select(item => item.Availability.State));
        Assert.Single(scan.SecurityPaths!, path => path.Capability == "process_execution");

        repo.Write("compile_commands.json", "[" + enabled + "," + disabled + "]");
        Assert.All(Commands(repo.Evidence()), command => Assert.Equal("conditional", command.Availability.State));
    }

    [Fact]
    public void RawStringKeepsItsLiteralThroughDelimiterRecoveryAndFakeDirectives()
    {
        using var repo = new TestRepository();
        repo.Write("label.cpp", """"
            int printf(const char *, ...);
            void label() {
                printf(R"tag(content)ta)other
            #if 0
            tail)tag");
                printf("after");
            }
            """");
        var rows = repo.Evidence();
        Assert.Equal("scanned", Assert.Single(rows.Coverage).Status);
        var calls = rows.Evidence.OfType<CallEvidence>().Where(item => item.Capability == "format_string_output").ToArray();
        Assert.Equal(2, calls.Length);
        Assert.Equal("content)ta)other\n#if 0\ntail", Assert.IsType<StringLiteral>(calls[0].Literals["format"].Value).Value);
        Assert.Equal("always", calls[1].Availability.State);
    }

    [Fact]
    public void CopyContractsFollowTheVisibleHeaderAndRejectReassignedOrOpaqueCounts()
    {
        using var repo = new TestRepository();
        repo.Write("wire/copy.hpp", """
            #include <cstring>
            namespace wire {
                inline void copy(const char *source, unsigned amount, char *dest) {
                    std::memcpy(dest, source, amount);
                }
                inline void overwrite(const char *source, unsigned amount, char *dest) {
                    amount = 0;
                    std::memcpy(dest, source, amount);
                }
            }
            """);
        repo.Write("other.hpp", """
            namespace unrelated {
                inline void copy(char *dest, const char *source, unsigned amount) {}
            }
            """);
        repo.Write("wire/use.cpp", """
            #include "copy.hpp"
            void accepted(char *out, const char *in, unsigned total) {
                if (total < 5) return;
                wire::copy(in, total-5, out);
            }
            void changed(char *out, const char *in, unsigned total, unsigned other) {
                if (total < 5) return;
                total = other;
                wire::copy(in, total-5, out);
            }
            void overwritten(char *out, const char *in, unsigned total) {
                wire::overwrite(in, total-5, out);
            }
            """);
        var report = repo.Evidence();
        var pairs = report.SecurityPaths!.Where(path => path.Capability == "subtracted_memory_extent").ToArray();
        Assert.Equal(2, pairs.Length);
        Assert.Single(pairs, path => path.State == "protected");
        Assert.Single(pairs, path => path.State == "unknown");
        Assert.All(report.Evidence.OfType<CallEvidence>().Where(e => e.RuleId == "c-family-defined-copy-contract"), contract =>
            Assert.Equal("wire/copy.hpp", contract.Captures["definition"].Location.Path));

        var pathReview = Assert.Single(repo.Reviews()["reviews"]!.AsArray().OfType<JsonObject>(),
            job => (string?)job["candidate"]?["capability"] == "subtracted_memory_extent");
        Assert.Contains(pathReview["facts"]!.AsArray(), fact => (string?)fact?["location"]?["path"] == "wire/copy.hpp");
    }

    [Fact]
    public void NativeSizeProofDistinguishesRejectingGuardsFromDiagnostics()
    {
        using var repo = new TestRepository();
        repo.Write("buffer.c", """
            void *malloc(unsigned long);
            void audit(int);
            void *checked(int count) {
                if (count < 0) return 0;
                return malloc((unsigned long)count);
            }
            void *diagnosed(int count) {
                if (count < 0) audit(count);
                return malloc(count);
            }
            void *preserved(int count) {
                if (count < 0) return 0;
                return malloc(count);
            }
            """);
        var scan = repo.Evidence();
        var sizes = scan.SecurityPaths!.Where(path => path.Capability == "signed_size_memory_operation").ToArray();
        Assert.Equal(2, sizes.Length);
        Assert.Single(sizes, path => path.State == "protected");
        Assert.Single(sizes, path => path.State == "unknown");
    }

    [Fact]
    public void NativeQueryClosureKeepsOnlyUnresolvedLocalOperandsForFollowUp()
    {
        using var repo = new TestRepository();
        repo.Write("queries.c", """
            int sqlite3_exec(void *, const char *, void *, void *, void *);
            void constant(void *db) {
                const char *text = "SELECT 1";
                sqlite3_exec(db, text, 0, 0, 0);
            }
            void indirect(void *db, const char *text) {
                sqlite3_exec(db, text, 0, 0, 0);
            }
            """);
        var evidence = repo.Evidence().Evidence.OfType<CallEvidence>().Where(e => e.RuleId == "c-sqlite-query").ToArray();
        Assert.Equal(2, evidence.Length);
        Assert.Contains(evidence, e => e.EnclosingSymbol == "constant" && e.Tags.Contains("query-closure:native-local-literal"));

        using var result = new TestRepository();
        ReviewBundles.CreateInventory(repo.Root, result.Root, false, null, null, null, out _);
        var value = ReviewBundles.InventoryList(result.Root, new(Selection: "value", Cwe: "CWE-89"));
        Assert.Empty(value["entries"]!.AsArray());
        var followUp = ReviewBundles.InventoryList(result.Root, new(Selection: "comprehensive", Cwe: "CWE-89"));
        Assert.Equal("indirect", (string?)Assert.Single(followUp["entries"]!.AsArray())?["symbol"]);
    }

    [Fact]
    public void CppContainerReviewsBindBorrowAndThrowToTypedPersistentStorage()
    {
        using var repo = new TestRepository();
        repo.Write("relations.cpp", """
            #include <vector>
            #include <map>
            std::map<int, std::vector<int>> rows;
            std::map<int, int *> addresses;
            void publish(int count) {
                for (int i=0; i<count; ++i) {
                    std::vector<int> &slot = rows[i];
                    slot.resize(count);
                    addresses.insert({i, &slot[0]});
                }
            }
            struct Job {};
            void prepare(int count) {
                std::vector<Job *> pending;
                for (int i=0; i<count; ++i) {
                    if (stop(i)) throw 0;
                    pending.push_back(new Job{});
                }
                for (auto *job : pending) delete job;
            }
            """);
        var evidence = repo.Evidence().Evidence.OfType<CallEvidence>().Where(e => e.Kind == "sensitive_operation").ToArray();
        Assert.Equal("publish", Assert.Single(evidence, e => e.RuleId == NativeDocument.VectorBorrowRule).EnclosingSymbol);
        Assert.Equal("prepare", Assert.Single(evidence, e => e.RuleId == NativeDocument.ExceptionCleanupRule).EnclosingSymbol);
    }

    private static IEnumerable<CallEvidence> Commands(EvidenceReport report) =>
        report.Evidence.OfType<CallEvidence>().Where(item => item.Capability == "process_execution");

    [Fact]
    public void RawNativeCallsRemainInventoryUnlessTheSameValueReachesThem()
    {
        using var repo = new TestRepository();
        repo.Write("file.c", """
            char *getenv(const char *);
            void *fopen(const char *, const char *);
            void *memcpy(void *, const void *, unsigned long);
            void catalogue(char *destination, const char *label) {
                getenv("OTHER_SETTING");
                memcpy(destination, label, 2);
                fopen(label, "r");
            }
            void input(char *destination) {
                const char *label = getenv("DEFAULT_LABEL");
                memcpy(destination, label, 2);
            }
            """);
        repo.Write("writer.cpp", """
            struct Text { int find(char); };
            void serialize(Text &message) { message.find('.'); }
            void store(mongocxx::collection &records, View filter) { records.find(filter); }
            """);
        var scan = repo.Evidence();
        Assert.Equal(2, scan.Evidence.OfType<CallEvidence>().Count(item => item.Capability == "buffer_write"));
        Assert.Single(scan.Evidence.OfType<CallEvidence>(), item => item.RuleId == "cpp-extended-nosql-query");
        var packet = repo.Reviews();
        Assert.Single(packet["reviews"]!.AsArray(), item => (string?)item?["candidate"]?["capability"] == "buffer_write");
        Assert.DoesNotContain(packet["observation_reviews"]!.AsArray(), item =>
            item?["evidence"]?.AsArray().Any(e => (string?)e?["capability"] is "filesystem_read" or "buffer_write") == true);
    }

    [Fact]
    public void SerializedBlobLengthMustMatchTheExactAllocationAndCopyExtent()
    {
        using var repo = new TestRepository();
        repo.Write("document.c", """
            typedef unsigned long size_t;
            void *load_blob(void *, size_t *);
            void *allocate_bytes(size_t);
            void *memcpy(void *, const void *, size_t);
            void load(void *input, unsigned items, int checked) {
                size_t length;
                size_t expected = sizeof(float) * items;
                void *contents = load_blob(input, &length);
                if (length != expected) return;
                void *storage = allocate_bytes(expected);
                memcpy(storage, contents, expected);
            }
            void different(void *input, unsigned items, size_t other) {
                size_t length;
                size_t expected = sizeof(float) * items;
                void *contents = load_blob(input, &length);
                if (length != other) return;
                void *storage = allocate_bytes(expected);
                memcpy(storage, contents, expected);
            }
            """);
        var paths = repo.Evidence().SecurityPaths!.Where(item => item.Capability == "serialized_blob_copy").ToArray();
        Assert.Equal(2, paths.Length);
        Assert.Single(paths, item => item.State == "protected");
        Assert.Single(paths, item => item.State == "unknown");
    }

    [Fact]
    public void FixedWidthProductRetainsTheExtentAssignmentAndMatchingGuard()
    {
        using var repo = new TestRepository();
        repo.Write("pixels.c", """
            typedef unsigned int uint32_t;
            void *memcpy(void *, const void *, unsigned long);
            void transfer(char *output, const char *input, uint32_t width, uint32_t layers) {
                uint32_t stride = width;
                unsigned bytes;
                if (!layers || stride > UINT32_MAX / layers) return;
                stride *= layers;
                bytes = stride;
                memcpy(output, input, bytes);
            }
            """);
        var scan = repo.Evidence();
        var path = Assert.Single(scan.SecurityPaths!, item => item.Capability == "arithmetic_multiplication");
        Assert.Equal("protected", path.State);
        var use = Assert.Single(scan.Evidence.OfType<CallEvidence>(), item => item.Id == path.SinkEvidenceId);
        Assert.Equal("bytes = stride", use.Captures["extent_definition"].Text);
    }

    [Fact]
    public void LiteralBuildTargetsApplyOnlyToTheirOwnSourcesAndLanguage()
    {
        using var repo = new TestRepository();
        const string source = """
            int system(const char *);
            #ifdef ENABLE_LABELS
            void label() { system("fixed"); }
            #else
            void label() { system(command); }
            #endif
            """;
        repo.Write("cmake/CMakeLists.txt", "add_executable(app app.c)\ntarget_compile_definitions(app PRIVATE ENABLE_LABELS)");
        repo.Write("cmake/app.c", source);
        repo.Write("cmake/other.c", source);
        repo.Write("meson/meson.build", "add_project_arguments('-DENABLE_LABELS', language : 'cpp')");
        repo.Write("meson/app.cpp", source);
        repo.Write("meson/other.c", source);
        repo.Write("bazel/BUILD.bazel", "cc_binary(name = 'app', srcs = ['app.cpp'], local_defines = ['ENABLE_LABELS'])");
        repo.Write("bazel/app.cpp", source);
        repo.Write("bazel/other.cpp", source);
        foreach (var items in Commands(repo.Evidence()).GroupBy(item => item.Location.Path))
            Assert.Equal(items.Key.Contains("other", StringComparison.Ordinal) ? ["conditional", "conditional"] : new[] { "always", "excluded" },
                items.Select(item => item.Availability.State));
    }
}
