using Mehscan.Testing;

namespace Mehscan.Cpp.Tests;

public sealed class NativeStreamTests
{
    [Fact]
    public void StdioReaderTracesBytesAndTheWrappedDescriptor()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("files.c", """
            #include <stdio.h>
            #include <fcntl.h>
            void read_entry(const char *path) {
                int fd = open(path, O_RDONLY);
                FILE *input = fdopen(fd, "r");
                char entry[96];
                if (!fgets(entry, sizeof(entry), input)) return;
                fopen(entry, "rb");
            }
            void read_dynamic(FILE *input) {
                char *item = 0;
                size_t capacity = 0;
                if (getline(&item, &capacity, input) < 0) return;
                fopen(item, "r");
            }
            void read_blocks(FILE *input, char *data, size_t count) {
                fread(data, 4, count, input);
            }
            """);

        var report = source.Evidence();
        var items = report.Evidence.OfType<CallEvidence>().ToArray();
        var adapter = Assert.Single(items, e => e.Callee.Canonical == "fdopen");
        Assert.Equal("fd", adapter.Captures["descriptor"].Text);
        var open = items.Single(e => e.Id == Assert.Single(adapter.RelatedEvidence!));
        Assert.Equal("path", open.Captures["path"].Text);
        var line = Assert.Single(items, e => e.Callee.Canonical == "fgets");
        Assert.Equal([open.Id, adapter.Id], line.RelatedEvidence!);
        var linePath = Assert.Single(report.SecurityPaths!, p => p.SourceEvidenceId == line.Id);
        Assert.Contains(linePath.Steps, step => step.EvidenceId == adapter.Id);
        var dynamic = Assert.Single(items, e => e.Callee.Canonical == "getline");
        Assert.Equal("item", dynamic.Captures["value"].Text);
        Assert.Contains(report.SecurityPaths!, p => p.SourceEvidenceId == dynamic.Id && p.Capability == "filesystem_read");
        var blocks = Assert.Single(items, e => e.Callee.Canonical == "fread");
        Assert.Equal("4", blocks.Captures["element_size"].Text);
        Assert.Equal("count", blocks.Captures["size"].Text);
        Assert.Equal("element_count", Assert.Single(blocks.OperandFacts!).Value);

        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        Assert.Contains(ReviewBundles.InventoryList(inventory, new(Selection: "value"))["entries"]!.AsArray(),
            entry => (string?)entry?["rule_id"] == "c-filesystem-read");
    }

    [Fact]
    public void TypedCppStreamsFollowOpenLineAndByteCountToTheirUse()
    {
        using var source = new TestRepository();
        source.Write("files.cpp", """
            #include <cstdio>
            #include <cstring>
            #include <fstream>
            #include <string>
            namespace { std::ofstream log; }
            void open_log(const char *path) {
                log.open(path, std::ios::app);
            }
            void read_entries(const char *path) {
                std::ifstream input;
                input.open(path, std::ios::binary);
                std::string item;
                while (std::getline(input, item)) {
                    std::fopen(item.c_str(), "r");
                }
            }
            void read_record(const char *path, char *out) {
                std::ifstream input(path);
                char record[32];
                input.read(record, sizeof(record));
                std::streamsize count = input.gcount();
                std::memcpy(out, record, count);
            }
            """);

        var report = source.Evidence();
        var items = report.Evidence.OfType<CallEvidence>().ToArray();
        var log = Assert.Single(items, e => e.Callee.Canonical == "std::ofstream::open");
        Assert.Equal("filesystem_write", log.Capability);
        var open = Assert.Single(items, e => e.Callee.Canonical == "std::ifstream::open");
        var line = Assert.Single(items, e => e.Callee.Canonical == "std::getline");
        Assert.Equal(open.Id, Assert.Single(line.RelatedEvidence!));
        var linePath = Assert.Single(report.SecurityPaths!, p => p.SourceEvidenceId == line.Id);
        Assert.Equal("item.c_str()", items.Single(e => e.Id == linePath.SinkEvidenceId).Captures["path"].Text);
        var read = Assert.Single(items, e => e.Callee.Canonical == "std::istream::read");
        Assert.Contains(items, e => e.Id == Assert.Single(read.RelatedEvidence!) && e.Callee.Canonical == "std::ifstream");
        var readPath = Assert.Single(report.SecurityPaths!, p => p.SourceEvidenceId == read.Id);
        Assert.Contains(readPath.Steps, step => step.Symbol == "byte count reported by gcount");
    }

    [Fact]
    public void StreamAnalysisRejectsLookalikeAndOverwrittenValues()
    {
        using var source = new TestRepository();
        source.Write("files.cpp", """
            #include <cstdio>
            #include <fstream>
            #include <sstream>
            struct Local {
                void open(const char *);
                void read(char *, int);
            };
            void replace(char *);
            void use(const char *path, std::FILE *input) {
                Local local;
                char buffer[96];
                local.open(path);
                local.read(buffer, 96);
                std::istringstream memory{"seed"};
                std::string item;
                std::getline(memory, item);
                std::fgets(buffer, sizeof(buffer), input);
                replace(buffer);
                std::fopen(buffer, "r");
            }
            """);

        var report = source.Evidence();
        Assert.Single(report.Evidence.OfType<CallEvidence>(), e => e.RuleId == "cpp-native-external-input" && e.Callee.Canonical == "fgets");
        Assert.Single(report.Evidence.OfType<CallEvidence>(), e => e.Capability == "filesystem_read");
        Assert.Empty(report.SecurityPaths ?? []);
    }
}
