using Mehscan.Testing;

namespace Mehscan.Java.Tests;

public sealed class JavaProvenanceTests
{
    [Theory]
    [InlineData("notes", false, false, true)]
    [InlineData("archive", false, false, false)]
    [InlineData("notes", true, false, false)]
    [InlineData("notes", false, true, false)]
    public void StoredFieldRequiresTheSameRepositoryAndAConsumerOfThatOperand(string repository, bool ignoreInput, bool shadowRuntime, bool expected)
    {
        using var source = new TestRepository();
        source.Write("Note.java", """
            package sample;
            class Note {
                String label;
                void setLabel(String label) { this.label = label; }
                String getLabel() { return label; }
            }
            interface NoteRepository {
                Note save(Note note);
                Note findById(long id);
            }
            interface ArchiveRepository {
                Note save(Note note);
                Note findById(long id);
            }
            """);
        source.Write("WriteNote.java", """
            package sample;
            import org.springframework.web.bind.annotation.*;
            class WriteNote {
                NoteRepository notes;
                @PostMapping("/label")
                void update(@RequestParam String label) {
                    Note note = new Note();
                    note.setLabel(label);
                    notes.save(note);
                }
            }
            """);
        source.Write("ReadNote.java", $$"""
            package sample;
            class ReadNote {
                NoteRepository notes;
                ArchiveRepository archive;
                Formatter formatter;
                void show(long id) throws Exception {
                    Note note = {{repository}}.findById(id);
                    String label = String.format("%s", note.getLabel());
                    formatter.display(label);
                }
            }
            class Formatter {
                void display(String label) throws Exception {
                    Runtime.getRuntime().exec({{(ignoreInput ? "\"catalog-preview\"" : "label")}});
                }
            }
            """);

        if (shadowRuntime)
            source.Write("Runtime.java", """
                package sample;
                class Runtime {
                    static Runtime getRuntime() { return new Runtime(); }
                    void exec(String value) {}
                }
                """);

        var report = source.Evidence(workers: 4);
        var stored = report.Evidence.OfType<JavaEvidence>().Where(e => e.RuleId == "java-persisted-user-command-construction-source").ToArray();
        if (!expected)
        {
            Assert.Empty(stored);
            Assert.DoesNotContain(report.SecurityPaths!, path => path.UncertaintyReasons?.Contains("stored_model_origin_is_syntactic") == true);
            return;
        }
        var persisted = Assert.Single(stored);
        var path = Assert.Single(report.SecurityPaths!, p => p.SourceEvidenceId == persisted.Id);
        var sink = Assert.Single(report.Evidence.OfType<JavaEvidence>(), e => e.Id == path.SinkEvidenceId);
        Assert.Equal("java-proved-shell-helper-invocation", sink.RuleId);
        Assert.Contains("stored_model_origin_is_syntactic", path.UncertaintyReasons!);
        Assert.Contains(path.Steps, step => step.Location.Path == "WriteNote.java" && step.EvidenceId == Assert.Single(persisted.RelatedEvidence!));
        Assert.Equal("ReadNote.java", sink.Captures!["helper_execution"].Location.Path);
        Assert.Contains(source.Reviews()["reviews"]!.AsArray(), e => (string?)e?["candidate"]?["sink"]?["id"] == sink.Id);
    }

    [Fact]
    public void SpringOwnerScopeComesFromTheAuthenticatedPrincipalAndADerivedQuery()
    {
        using var source = new TestRepository();
        source.Write("Page.java", """
            import org.springframework.data.jpa.repository.JpaRepository;
            import org.springframework.data.jpa.repository.Query;
            import org.springframework.security.core.context.SecurityContextHolder;
            class Page {}
            interface PageRepository extends JpaRepository<Page, Long> {
                Page findByOwnerName(String name);
                @Query("select p from Page p")
                Page findByUsername(String name);
            }
            class Pages {
                PageRepository pages;
                void load(String assertedName) {
                    var auth = SecurityContextHolder.getContext().getAuthentication();
                    String name = auth.getName();
                    pages.findByOwnerName(name);
                    pages.findByOwnerName(assertedName);
                    pages.findByUsername(name);
                }
            }
            """);
        var java = source.Evidence().Evidence.OfType<JavaEvidence>().ToArray();
        var control = Assert.Single(java, e => e.RuleId == "java-spring-data-owner-scoped-resource-control");
        Assert.Equal("owner_scoped", control.Context.ResourcePolicy?.State);
        Assert.Equal("name", control.Captures!["filter"].Text);
        Assert.Equal(2, java.Count(e => e.RuleId == "java-spring-data-resource-access"));
    }

    [Fact]
    public void JacksonLinksBuilderEvidenceOnlyToTheConfiguredMapper()
    {
        using var source = new TestRepository();
        source.Write("Catalog.java", """
            import com.fasterxml.jackson.databind.ObjectMapper;
            import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
            import com.fasterxml.jackson.annotation.JsonTypeInfo;
            import com.fasterxml.jackson.annotation.JsonSubTypes;
            class Catalog {
                @JsonTypeInfo(use = JsonTypeInfo.Id.NAME)
                @JsonSubTypes(@JsonSubTypes.Type(value = Book.class, name = "book"))
                static class Book {}
                void read(String data) throws Exception {
                    var policy = BasicPolymorphicTypeValidator.builder().allowIfSubType("example.catalog.").build();
                    var scoped = new ObjectMapper();
                    var alias = scoped;
                    var separate = new ObjectMapper();
                    alias.activateDefaultTyping(policy);
                    scoped.readValue(data, Book.class);
                    separate.readValue(data, Object.class);
                }
            }
            """);
        var java = source.Evidence().Evidence.OfType<JavaEvidence>().ToArray();
        var policy = Assert.Single(java, e => e.RuleId == "java-jackson-polymorphic-type-allowlist-control");
        Assert.Single(java, e => e.RuleId == "java-jackson-named-subtype-control");
        var reads = java.Where(e => e.RuleId == "java-jackson-object-deserialization").ToArray();
        Assert.Equal(2, reads.Length);
        Assert.Equal(policy.Id, Assert.Single(reads[0].RelatedEvidence!));
        Assert.Null(reads[1].RelatedEvidence);
        Assert.Single(java, e => e.RuleId == "java-jackson-fixed-target-control");
    }

    [Fact]
    public void JpaNamedParameterMustReferToAnUnquotedQuerySlot()
    {
        using var source = new TestRepository();
        source.Write("Notes.java", """
            import org.springframework.data.jpa.repository.Query;
            import org.springframework.data.repository.query.Param;
            interface Notes {
                @Query("select n from Note n where n.title = :title")
                Object find(@Param("title") String value);
                @Query("select n from Note n where n.title = ':title'")
                Object fixedTitle(@Param("title") String unused);
            }
            """);
        var java = source.Evidence().Evidence.OfType<JavaEvidence>().ToArray();
        var control = Assert.Single(java, e => e.RuleId == "java-spring-data-named-parameter-control");
        Assert.Equal("find", control.EnclosingSymbol);
    }

    [Fact]
    public void SpringHtmlDeclarationYieldsToAnExplicitResponseMediaType()
    {
        using var source = new TestRepository();
        source.Write("Books.java", """
            import org.springframework.web.bind.annotation.*;
            import org.springframework.http.MediaType;
            import org.springframework.http.ResponseEntity;
            class Books {
                @GetMapping(value = "/books", produces = MediaType.TEXT_HTML_VALUE)
                ResponseEntity<String> page(@RequestParam String label) {
                    return ResponseEntity.ok().body(label);
                }
                @GetMapping(value = "/titles", produces = MediaType.TEXT_HTML_VALUE)
                ResponseEntity<String> titles(@RequestParam String label) {
                    return ResponseEntity.ok().contentType(MediaType.TEXT_PLAIN).body(label);
                }
            }
            """);
        var report = source.Evidence();
        var sink = Assert.Single(report.Evidence.OfType<JavaEvidence>(), e => e.RuleId == "java-spring-responseentity-html-output");
        Assert.Equal("page", sink.EnclosingSymbol);
        Assert.Equal(sink.Id, Assert.Single(report.SecurityPaths!).SinkEvidenceId);
    }
}
