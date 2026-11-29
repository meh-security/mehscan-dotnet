using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Cpp.Tests;

public sealed class NativeParityTests
{
    [Fact]
    public void CppInventoryReopensForComprehensiveSourceReview()
    {
        using var source = new TestRepository();
        using var output = new TestRepository();
        source.Write("bounds.cpp", """
            unsigned decode_length(const char *);
            void CopyFrom(const char *, unsigned);
            void collect(const char *input, unsigned offset, unsigned total) {
                unsigned span = decode_length(input);
                if (offset + span > total) return;
                CopyFrom(input + offset, span);
            }
            """);
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(source.Root, inventory, false, null, null, null, out _);
        var entry = Assert.Single(ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive"))["entries"]!.AsArray());
        string id = (string)entry!["review_id"]!;
        var plan = ReviewBundles.SourcePlan(source.Root, inventory, [id], true);
        Assert.NotEmpty(plan["assignments"]!.AsArray());
        var cache = JsonNode.Parse(File.ReadAllText(Path.Combine(inventory, "scan-cache.json")));
        Assert.Equal(NativeEvidence.ReviewRevision, (string?)cache!["cpp_effect_revision"]);
    }

    [Theory]
    [InlineData("c")]
    [InlineData("cpp")]
    public void CopyCountsRespectIntegerConversionsAndActualGuardBranches(string extension)
    {
        using var source = new TestRepository();
        source.Write("lengths." + extension, """
            void converted(char *dst, const char *src, int length) {
                if (length < 010u) return;
                memcpy(dst, src, length - 8);
            }
            void octal(char *dst, const char *src, unsigned length) {
                if (length < 011) return;
                memcpy(dst, src, length - 10);
            }
            void binary(char *dst, const char *src, unsigned length) {
                if (length >= 0x0c) memcpy(dst, src, length - 0b1100);
            }
            void nonzero(char *dst, const char *src, unsigned length) {
                if (!length) return;
                memcpy(dst, src, length - 1);
            }
            void repeated(char *dst, const char *src, unsigned length) {
                if (length < 8) return;
                for (int i = 0; i < 2; ++i) {
                    memcpy(dst, src, length - 8);
                    --length;
                }
            }
            """);
        var report = source.Evidence();
        var state = States(report, "subtracted_memory_extent");
        Assert.Equal("unknown", state["converted"]);
        Assert.Equal("unknown", state["octal"]);
        Assert.Equal("protected", state["binary"]);
        Assert.Equal("protected", state["nonzero"]);
        Assert.Equal("unknown", state["repeated"]);
    }

    [Fact]
    public void CompilationDatabaseConsensusAndStaticMetadataRespectRepositoryScope()
    {
        using var source = new TestRepository();
        const string code = """
            #ifdef ENABLE
            void selected(void) { getenv("enabled"); }
            #else
            void fallback(void) { getenv("disabled"); }
            #endif
            """;
        source.Write("feature/impl.c", code);
        source.Write("feature/impl.h", code);
        source.Write("plugin/extra.c", code);
        source.Write("feature/CMakeLists.txt", """
            add_compile_definitions(ENABLE)
            if(OPTION)
              add_compile_definitions(EXTRA)
            endif()
            """);
        source.Write("plugin/CMakeLists.txt", "add_compile_definitions(ENABLE)");
        source.Write(".gitignore", "plugin/CMakeLists.txt\n");

        Assert.Equal("always", Active("feature/impl.c"));
        Assert.Equal("always", Active("feature/impl.h"));
        Assert.Equal("conditional", Active("plugin/extra.c"));
        var withTrailingSeparator = Scanner.Evidence(new Repository(source.Root + Path.DirectorySeparatorChar), false, 1, null);
        Assert.Equal("always", Assert.Single(withTrailingSeparator.Evidence.OfType<CallEvidence>(),
            item => item.Location.Path == "feature/impl.c" && item.EnclosingSymbol == "selected").Availability.State);
        var singleFile = Scanner.Evidence(new Repository(Path.Combine(source.Root, "feature/impl.c")), false, 1, null);
        Assert.Equal("conditional", Assert.Single(singleFile.Evidence.OfType<CallEvidence>(),
            item => item.EnclosingSymbol == "selected").Availability.State);

        source.Write("feature/main.c", "void main_impl(void) {}");
        source.Write("compile_commands.json", """
            [{"directory":".","file":"feature/main.c","arguments":["cc","-UENABLE","feature/main.c"]}]
            """);
        Assert.Equal("excluded", Active("feature/impl.c"));
        Assert.Equal("excluded", Active("feature/impl.h"));
        Assert.Equal("conditional", Active("plugin/extra.c"));

        source.Write("compile_commands.json", "[broken");
        var diagnostic = Assert.Single(source.Scan()["diagnostics"]!.AsArray());
        Assert.Equal("compile_commands.json", (string?)diagnostic!["path"]);
        Assert.Equal("conditional", Active("feature/impl.c"));

        string Active(string path) => Assert.Single(source.Evidence().Evidence.OfType<CallEvidence>(),
            item => item.Location.Path == path && item.EnclosingSymbol == "selected").Availability.State;
    }

    [Fact]
    public void ConditionalContainerReviewsKeepCompatibleAlternativesAndIgnoreMacroMethods()
    {
        using var source = new TestRepository();
        source.Write("storage.cpp", """
            std::map<int,std::vector<int>> rows;
            std::map<int,int*> borrowed;
            void publish(int n) {
              for (int i = 0; i < n; ++i) {
            #ifdef STORAGE
                std::vector<int>& cell = rows[i];
            #endif
            #ifdef GROW_FAST
                cell.resize(n);
                borrowed.insert({i, &cell[0]});
            #else
                cell.push_back(i);
                borrowed.insert({i, &cell[0]});
            #endif
              }
            }
            struct Item { int value; };
            void load(int n) {
              std::vector<Item*> pending;
              for (int i = 0; i < n; ++i) {
                if (invalid(i)) throw 1;
            #ifdef NEW_STYLE
                pending.emplace_back(new Item{1});
            #else
                pending.push_back(new Item{2});
            #endif
              }
            }
            #define resize replace
            #define push_back append
            void macro_methods(int n) {
              std::vector<Item*> pending;
              for (int i = 0; i < n; ++i) {
                auto &cell = rows[i];
                if (invalid(i)) throw 1;
                pending.push_back(new Item{1});
              }
            }
            """);
        var matches = source.Evidence().Evidence.OfType<CallEvidence>().ToArray();
        var borrow = Assert.Single(matches, e => e.RuleId == NativeDocument.VectorBorrowRule);
        Assert.Contains("STORAGE", borrow.Availability.Condition);
        Assert.Contains(" || ", borrow.Availability.Condition);
        Assert.Contains("outward_call_1", borrow.Captures.Keys);
        var cleanup = Assert.Single(matches, e => e.RuleId == NativeDocument.ExceptionCleanupRule);
        Assert.Contains("allocation_1", cleanup.Captures.Keys);
        Assert.Contains(" || ", cleanup.Availability.Condition);
    }

    [Fact]
    public void RequiredStateFollowsTheDeclaredExternalConsumerAndExactMemberGuard()
    {
        using var source = new TestRepository();
        source.Write("sample.h", """
            typedef struct pixel { unsigned char channel; } pixel;
            typedef struct frame { pixel *table; pixel *other; } frame;
            unsigned lookup(pixel *table);
            """);
        source.Write("lookup.c", """
            #include "sample.h"
            unsigned lookup(pixel *table) { return table[0].channel; }
            """);
        source.Write("frame.c", """
            #include "sample.h"
            void abort(void);
            void report_issue(const char *);
            pixel *allocate_table(void);
            void initialize(frame *f, pixel *table) {
                if (!table) { report_issue("missing table"); return; }
                f->table = allocate_table();
            }
            unsigned exact(frame *f) {
                if (!f->table) abort();
                return lookup(f->table);
            }
            unsigned different(frame *f) {
                if (!f->other) abort();
                return lookup(f->table);
            }
            """);
        var report = source.Evidence();
        var paths = report.SecurityPaths!.Where(p => p.Capability == "state_dependent_dereference").ToArray();
        Assert.Equal(2, paths.Length);
        Assert.All(paths, path => Assert.Equal("lookup.c", path.Steps[^1].Location.Path));
        Assert.Single(paths, path => path.State == "protected");
        Assert.Single(paths, path => path.State == "unknown");
    }

    [Fact]
    public void ArchitectureGuardMustCoverTheActualMacroFactorAndBothAdditions()
    {
        using var source = new TestRepository();
        source.Write("width.c", """
            typedef unsigned long size_t;
            typedef struct image { unsigned columns; } image;
            #define SIZE_CEILING ((size_t)-1)
            #define PIXEL_BYTES(columns) ((size_t)(columns) * 4)
            void *malloc(size_t);
            void abort(void);
            void exact(image *state) {
                size_t bytes;
                bytes = ((state->columns + 7) & ~7U);
                if (bytes > (SIZE_CEILING - 3) / 4) return;
                bytes = PIXEL_BYTES(bytes) + 1;
                malloc(bytes + 2);
            }
            void weak(image *state) {
                size_t bytes;
                int large = 0;
                bytes = ((state->columns + 7) & ~7U);
                if (bytes > (SIZE_CEILING - 2) / 4) large = 1;
                if (large == 1) abort();
                bytes = PIXEL_BYTES(bytes) + 1;
                malloc(bytes + 2);
            }
            """);
        var report = source.Evidence();
        var states = States(report, "allocation_size_computation");
        Assert.Equal("protected", states["exact"]);
        Assert.Equal("unknown", states["weak"]);
        Assert.Equal(2, report.Evidence.OfType<CallEvidence>().Count(item => item.RuleId == "c-family-architecture-size-validation"));
    }

    [Fact]
    public void OperandFactsExposeCallerArgumentsButStopAtChangedBindings()
    {
        using var source = new TestRepository();
        source.Write("wire.c", """
            unsigned decode_length(const char *);
            void CopyFrom(const char *, unsigned);
            static void append(const char *bytes, unsigned total, unsigned pos) {
                unsigned length = decode_length(bytes);
                pos += 1;
                if (pos + length > total) return;
                CopyFrom(bytes + pos, length);
            }
            void parse(const char *buf) { append(buf, 24, 0); }
            """);
        var report = source.Evidence();
        var sink = Assert.Single(report.Evidence.OfType<CallEvidence>(), e => e.Capability == "remaining_input_read");
        var facts = Assert.IsType<OperandFact[]>(sink.Context.OperandFacts);
        Assert.Equal(3, facts.Count(f => f.Kind == "native_operand_declaration"));
        Assert.Equal("total", Assert.Single(facts, f => f.Kind == "local_call_argument").Value);
        Assert.Contains(facts, f => f.Kind == "operand_boundary" && f.Value == "pos" && f.RemainingChecks.Contains("parameter_mutation_or_escape"));
        Assert.Equal("unknown", Assert.Single(report.SecurityPaths!).State);
    }

    [Fact]
    public void ExplicitEarlyCleanupSurvivesBorrowingCallsAndOwnershipTransferIsSeparate()
    {
        using var source = new TestRepository();
        source.Write("cleanup.c", """
            struct state { void *held; };
            void *malloc(unsigned long);
            void free(void *);
            int read_config(void *);
            int close_buffer(int enabled) {
                void *bytes = malloc(64);
                if (!bytes) return -1;
                if (read_config(bytes) < 0) {
                    free(bytes);
                    return -2;
                }
                if (enabled) goto done;
            done:
                free(bytes);
                return 0;
            }
            int store_buffer(struct state *owner, int save) {
                void *bytes = malloc(64);
                if (!bytes) return -1;
                if (save) {
                    owner->held = bytes;
                    return 0;
                }
                free(bytes);
                return 1;
            }
            """);
        var path = Assert.Single(source.Evidence().SecurityPaths!, p => p.Capability == "local_heap_deallocation");
        Assert.Equal("protected", path.State);
    }

    [Fact]
    public void PosixTokenizerBorrowsTheBufferAndShadowedCallsStayUnresolved()
    {
        using var source = new TestRepository();
        source.Write("options.c", """
            char *strdup(const char *);
            char *strtok_r(char *, const char *, char **);
            void free(void *);
            int parse_options(const char *input, int cancel) {
                char *buffer = strdup(input);
                if (buffer == 0) return -1;
                char *cursor;
                for (char *option = strtok_r(buffer, ":", &cursor); option;
                     option = strtok_r(0, ":", &cursor)) {
                    if (cancel) return -2;
                }
                free(buffer);
                return 0;
            }
            int parse_custom(const char *input, int cancel,
                             char *(*strtok_r)(char *, const char *, char **)) {
                char *buffer = strdup(input);
                if (buffer == 0) return -1;
                char *cursor;
                strtok_r(buffer, ":", &cursor);
                if (cancel) return -2;
                free(buffer);
                return 0;
            }
            """);

        var states = States(source.Evidence(), "local_heap_deallocation");
        Assert.Equal("unknown", Assert.Single(states).Value);
        Assert.Contains("parse_options", states.Keys);
    }

    private static Dictionary<string, string> States(EvidenceReport report, string capability)
    {
        var named = report.Evidence.OfType<CallEvidence>().ToDictionary(item => item.Id);
        return report.SecurityPaths!.Where(path => path.Capability == capability)
            .ToDictionary(path => named[path.SinkEvidenceId].EnclosingSymbol!, path => path.State);
    }
}
