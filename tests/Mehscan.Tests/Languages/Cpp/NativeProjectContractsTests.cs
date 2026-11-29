using Mehscan.Testing;

namespace Mehscan.Cpp.Tests;

public sealed class NativeProjectContractsTests
{
    [Fact]
    public void OwnershipRegistrationUsesTheSameRecordAndSelectedProfile()
    {
        using var repo = new TestRepository();
        repo.Write("state.h", """
            typedef struct payload { char *bytes; unsigned ownership; } payload;
            #define OWN_BYTES 4u
            """);
        repo.Write("store.c", """
            #include "state.h"
            char *allocate_bytes(unsigned);
            void create(payload *target, unsigned size) {
            #if ENABLE_OWNER
                target->ownership |= OWN_BYTES;
            #endif
                target->bytes = allocate_bytes(size);
            }
            """);
        repo.Write("dispose.c", """
            #include "state.h"
            void release_bytes(char *);
            void dispose(payload *target) {
                if (target->ownership & OWN_BYTES) release_bytes(target->bytes);
            }
            """);
        repo.Write("other.c", """
            typedef struct payload { int *bytes; unsigned ownership; } payload;
            #define OWN_BYTES 4u
            void release_other(int *);
            void dispose(payload *target) {
                if (target->ownership & OWN_BYTES) release_other(target->bytes);
            }
            """);

        PathState("0", "unknown");
        PathState("1", "protected");

        void PathState(string flag, string state)
        {
            repo.Write("compile_commands.json",
                $$"""[{"directory":".","file":"store.c","arguments":["cc","-DENABLE_OWNER={{flag}}","store.c"]}]""");
            var report = repo.Evidence();
            var path = Assert.Single(report.SecurityPaths!, p => p.Capability == "ownership_gated_release");
            Assert.Equal(state, path.State);
            Assert.Equal("dispose.c", path.Steps[^1].Location.Path);
            Assert.Equal(state == "protected" ? 1 : 0, path.ProtectionEvidenceIds?.Length ?? 0);
        }
    }

    [Fact]
    public void BracedReturnUsesItsVisibleConstructorAndExactRejectingHelper()
    {
        using var repo = new TestRepository();
        repo.Write("codec/value.hpp", """
            namespace wire {
                struct Value { Value(const char*, unsigned); char bytes[64]; };
                void require(bool);
            }
            """);
        repo.Write("codec/value.cpp", """
            #include "value.hpp"
            namespace wire {
                Value::Value(const char* source, unsigned count) { std::copy_n(source, count, bytes); }
                void require(bool okay) { if (!okay) throw 1; }
            }
            """);
        repo.Write("codec/read.cpp", """
            #include "value.hpp"
            namespace codec {
                namespace format = wire;
                using Packet = format::Value;
                Packet guarded(const char* bytes, unsigned bytesRead) {
                    wire::require(bytesRead >= 4);
                    return {bytes + 4, bytesRead - 4};
                }
                using wire::Value;
                Value unchecked(const char* bytes, unsigned bytesRead) {
                    return {bytes + 4, bytesRead - 4};
                }
                Value otherArgument(const char* bytes, unsigned bytesRead, unsigned expected) {
                    wire::require(expected >= 4);
                    return {bytes + 4, bytesRead - 4};
                }
            }
            """);
        repo.Write("elsewhere.cpp", """
            namespace stray {
                struct Value { Value(const char*, unsigned); };
                Value::Value(const char*, unsigned) {}
            }
            """);

        var report = repo.Evidence();
        var evidence = report.Evidence.OfType<CallEvidence>().ToDictionary(item => item.Id);
        var paths = report.SecurityPaths!.Where(path => evidence[path.SinkEvidenceId].RuleId == "c-family-subtracted-copy-extent")
            .ToDictionary(path => evidence[path.SinkEvidenceId].EnclosingSymbol!, path => path.State);
        Assert.Equal(3, paths.Count);
        Assert.Equal("protected", paths["guarded"]);
        Assert.Equal("unknown", paths["unchecked"]);
        Assert.Equal("unknown", paths["otherArgument"]);
        Assert.All(evidence.Values.Where(item => item.RuleId == "c-family-defined-copy-contract"),
            item => Assert.Equal("codec/value.cpp", item.Captures["definition"].Location.Path));
    }

    [Theory]
    [InlineData("c")]
    [InlineData("cpp")]
    public void ExactDocumentedStatusClosesOnlyUsesAfterTheEffectiveRejection(string extension)
    {
        using var repo = new TestRepository();
        repo.Write("session." + extension, """
            typedef struct session session;
            enum { CLOSED = 2, READY = 3 };
            /* Polls the session. Returns CLOSED if the session is no longer valid. */
            int poll_session(session *item) { return READY; }
            """);
        repo.Write("worker." + extension, """
            typedef struct session { int events; } session;
            enum { CLOSED = 2, READY = 3 };
            extern int poll_session(session *);
            void inspect(int);
            void renewed_status(session *item) {
                int status = poll_session(item);
                if (status == CLOSED) return;
                inspect(item->events);
            }
            void replaced_status(session *item) {
                int status = poll_session(item);
                status = READY;
                if (status == CLOSED) return;
                inspect(item->events);
            }
            void skip_iteration(session *item, int iterations) {
                for (int i = 0; i < iterations; i++) {
                    if (CLOSED == poll_session(item)) continue;
                    inspect(item->events);
                }
            }
            void shadowed_pointer(session *item, session *replacement) {
                poll_session(item);
                { session *item = replacement; inspect(item->events); }
            }
            void replaced_pointer(session *item, session *replacement) {
                poll_session(item);
                item = replacement;
                inspect(item->events);
            }
            """);
        repo.Write("unrelated." + extension, """
            typedef struct session { int events; } session;
            extern int poll_session(int);
            void unrelated(session *item) { poll_session(7); inspect(item->events); }
            """);

        var report = repo.Evidence();
        var evidence = report.Evidence.OfType<CallEvidence>().ToDictionary(item => item.Id);
        var paths = report.SecurityPaths!.Where(path => path.Capability == "post_invalidation_use")
            .ToDictionary(path => evidence[path.SinkEvidenceId].EnclosingSymbol!, path => path.State);
        Assert.Equal(3, paths.Count);
        Assert.Equal("protected", paths["renewed_status"]);
        Assert.Equal("unknown", paths["replaced_status"]);
        Assert.Equal("protected", paths["skip_iteration"]);
        Assert.All(evidence.Values.Where(item => item.Capability == "invalidating_return_contract"),
            item => Assert.Equal("session." + extension, item.Captures["contract_definition"].Location.Path));
    }

    [Fact]
    public void VerifiedDrogonFilterClosesAuthenticationAndOnlyAnExactOwnerGuardClosesResourceAccess()
    {
        using var repo = new TestRepository();
        repo.Write("Library.h", """
            ADD_METHOD_TO(Library::removeMine, "/mine/{1}", Delete, "MemberFilter");
            ADD_METHOD_TO(Library::removeOther, "/other/{1}", Delete, "MemberFilter");
            ADD_METHOD_TO(Library::removeOpen, "/open/{1}", Delete, "HeaderFilter");
            """);
        repo.Write("Filters.cpp", """
            struct TokenVerifier { auto authenticated(const std::string &); };
            void MemberFilter::doFilter(const HttpRequestPtr &req, FilterCallback &&fail, FilterChainCallback &&proceed) {
                auto header = req->getHeader("Authorization");
                TokenVerifier verifier;
                auto decoded = verifier.authenticated(header);
                auto principal = decoded.get_payload_claim("member").as_int();
                req->attributes()->insert("identity", principal);
                proceed();
            }
            void HeaderFilter::doFilter(const HttpRequestPtr &req, FilterCallback &&fail, FilterChainCallback &&proceed) {
                if (!req->getHeader("Authorization").empty()) proceed();
            }
            """);
        repo.Write("Verifier.cpp", """
            auto TokenVerifier::authenticated(const std::string &text) {
                auto decoded = jwt::decode(text);
                auto verifier = jwt::verify().allow_algorithm(jwt::algorithm::rs256(key));
                verifier.verify(decoded);
                return decoded;
            }
            """);
        repo.Write("Library.cpp", """
            void Library::removeMine(const HttpRequestPtr &req, int article) {
                auto user = req->attributes()->get<int>("identity");
                if (user != article) return;
                mapper.deleteBy(Criteria(Article::Cols::_id, EQ, article));
            }
            void Library::removeOther(const HttpRequestPtr &req, int article) {
                auto user = req->attributes()->get<int>("identity");
                if (user != 1) return;
                mapper.deleteBy(Criteria(Article::Cols::_id, EQ, article));
            }
            void Library::removeOpen(const HttpRequestPtr &req, int article) {
                auto user = req->attributes()->get<int>("identity");
                if (user != article) return;
                mapper.deleteBy(Criteria(Article::Cols::_id, EQ, article));
            }
            """);

        var report = repo.Evidence();
        Assert.Equal(2, report.SecurityPaths!.Count(p => p.Capability == "authentication" && p.State == "protected"));
        Assert.Single(report.SecurityPaths!, p => p.Capability == "authentication" && p.State == "unknown");
        Assert.Equal(2, report.SecurityPaths!.Count(p => p.Capability == "resource_access"));
        var ownerScoped = Assert.Single(report.Evidence.OfType<CallEvidence>(), e => e.Policy?.State == "owner_scoped");
        Assert.EndsWith("removeMine", ownerScoped.EnclosingSymbol);
    }

    [Fact]
    public void CallbackRestorationMustUseTheOriginalFieldAndReachEveryReturn()
    {
        using var repo = new TestRepository();
        repo.Write("callbacks.h", """
            typedef struct slot { int marker; } slot;
            typedef struct box { slot *active; } box;
            int deliver(box *, int (*)(void*), void *);
            """);
        repo.Write("deliver.c", """
            #include "callbacks.h"
            int deliver(box *state, int (*action)(void*), void *argument) {
                int result = action(argument);
                return result + state->active->marker;
            }
            """);
        repo.Write("callbacks.c", """
            #include "callbacks.h"
            int restore(void *argument) {
                box *state = (box *)argument;
                slot temporary;
                slot *original = state->active;
                state->active = &temporary;
                state->active = original;
                return 0;
            }
            int early_return(void *argument) {
                box *state = (box *)argument;
                slot temporary;
                slot *original = state->active;
                state->active = &temporary;
                if (original == 0) return 0;
                state->active = original;
                return 1;
            }
            int stable(box *one) { return deliver(one, restore, one); }
            int partial(box *one) { return deliver(one, early_return, one); }
            int mismatched(box *one, box *two) { return deliver(one, early_return, two); }
            """);

        var report = repo.Evidence();
        var evidence = report.Evidence.OfType<CallEvidence>().ToDictionary(item => item.Id);
        var paths = report.SecurityPaths!.Where(p => p.Capability == "post_return_dereference")
            .ToDictionary(p => evidence[p.SourceEvidenceId].EnclosingSymbol!, p => p.State);
        Assert.Equal(2, paths.Count);
        Assert.Equal("protected", paths["restore"]);
        Assert.Equal("unknown", paths["early_return"]);
    }

    [Fact]
    public void ArchitectureExtentTracksTheLocalAcrossTheSizeMacroAndItsConsumer()
    {
        using var repo = new TestRepository();
        repo.Write("blocks.c", """
            typedef unsigned long size_t;
            struct table { unsigned columns; };
            #define BLOCK_BYTES(cells) ((size_t)(cells)*sizeof(unsigned))
            void *allocate(size_t amount);
            void actual(struct table *data) {
                size_t extent;
                extent = ((data->columns + 7) & ~7U);
                extent = BLOCK_BYTES(extent) + 2;
                allocate(extent);
            }
            void reset(struct table *data) {
                size_t extent;
                extent = ((data->columns + 7) & ~7U);
                extent = BLOCK_BYTES(extent) + 2;
                extent = 32;
                allocate(extent);
            }
            """);

        var report = repo.Evidence();
        var path = Assert.Single(report.SecurityPaths!, p => p.Capability == "allocation_size_computation");
        Assert.Equal("unknown", path.State);
        var sink = Assert.Single(report.Evidence.OfType<CallEvidence>(), e => e.Id == path.SinkEvidenceId);
        Assert.Equal("actual", sink.EnclosingSymbol);
        Assert.Equal("BLOCK_BYTES(extent)", sink.Captures["size_macro"].Text);
    }

    [Fact]
    public void FailedConversionKeepsTheEarlierAllocationUnderReview()
    {
        using var repo = new TestRepository();
        repo.Write("convert.c", """
            typedef unsigned long size_t;
            void *malloc(size_t);
            void free(void *);
            char *convert(const char *);
            int prepare(int mode) {
                char *raw;
                if (mode) {
                    raw = malloc(20);
                } else {
                    raw = malloc(30);
                }
                if (!raw) return -1;
                char *converted = convert(raw);
                if (!converted) return -2;
                free(converted);
                free(raw);
                return 0;
            }
            """);

        var report = repo.Evidence();
        var paths = report.SecurityPaths!.Where(p => p.Capability == "local_heap_deallocation").ToArray();
        Assert.Equal(2, paths.Length);
        Assert.All(paths, path =>
        {
            Assert.Equal("unknown", path.State);
            Assert.Contains("ownership_transfer_on_failing_callee_unproven", path.UncertaintyReasons!);
            Assert.Contains(path.Steps, s => s.Kind == "assignment" && s.Symbol?.Contains("failing callee", StringComparison.Ordinal) == true);
        });
    }

    [Fact]
    public void CursorAdvanceRequiresTheExactPriorGuardAndUnchangedAddend()
    {
        using var repo = new TestRepository();
        repo.Write("sequence.c", """
            unsigned decode_length(const unsigned char *);
            void CopyFrom(const unsigned char *, unsigned);
            void sequence(const unsigned char *bytes, unsigned total) {
                unsigned offset = 8;
                if (total < 8) return;
                unsigned first = decode_length(bytes);
                if (first > total - offset) return;
                offset += first;
                unsigned next = decode_length(bytes + offset);
                if (next > total - offset) return;
                CopyFrom(bytes + offset, next);
            }
            void changed(const unsigned char *bytes, unsigned total) {
                unsigned offset = 8;
                if (total < 8) return;
                unsigned first = decode_length(bytes);
                if (first > total - offset) return;
                first++;
                offset += first;
                unsigned next = decode_length(bytes + offset);
                if (next > total - offset) return;
                CopyFrom(bytes + offset, next);
            }
            """);

        var report = repo.Evidence();
        var evidence = report.Evidence.OfType<CallEvidence>().ToDictionary(item => item.Id);
        var paths = report.SecurityPaths!.Where(p => p.Capability == "remaining_input_read")
            .ToDictionary(p => evidence[p.SinkEvidenceId].EnclosingSymbol!, p => p.State);
        Assert.Equal(2, paths.Count);
        Assert.Equal("protected", paths["sequence"]);
        Assert.Equal("unknown", paths["changed"]);
    }
}
