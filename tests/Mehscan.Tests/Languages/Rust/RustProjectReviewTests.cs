using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Rust.Tests;

public sealed class RustProjectReviewTests
{
    [Fact]
    public void CarriesExtractorThroughRenamedWorkspaceDependencyAndKeepsItsOriginalSource()
    {
        using var repo = new TestRepository();
        repo.Write("Cargo.toml", """
            [workspace]
            members = ["server", "storage"]
            [workspace.dependencies]
            book_store = { package = "catalogue-storage", path = "storage" }
            """);
        repo.Write("server/Cargo.toml", """
            [package]
            name = "catalogue-server"
            [dependencies]
            book_store.workspace = true
            """);
        repo.Write("server/src/main.rs", """
            use axum::extract::Query;
            use book_store::search as select_books;
            fn list(Query(order): Query<String>) { select_books(&order); }
            """);
        repo.Write("storage/Cargo.toml", """
            [package]
            name = "catalogue-storage"
            [lib]
            path = "db/library.rs"
            """);
        repo.Write("storage/db/library.rs", "mod queries; pub use crate::queries::lookup as search;");
        repo.Write("storage/db/queries.rs", """
            pub fn lookup(query: &str) { let _ = sqlx::query(query); }
            """);
        repo.Write("shadow/Cargo.toml", "[package]\nname = \"book_store\"\n");
        repo.Write("shadow/src/lib.rs", "pub fn search(_order: &str) {}");

        var scan = repo.Evidence(workers: 4);
        var rows = scan.Evidence.OfType<RustEvidence>().ToArray();
        var request = Assert.Single(rows, e => e.RuleId == "rust-axum-request-extractor");
        var handoff = Assert.Single(rows, e => e.RuleId == "rust-cross-file-forwarded-input");
        Assert.Equal("server/src/main.rs", handoff.Captures!["controller_call"].Location.Path);
        var query = Assert.Single(rows, e => e.RuleId == "rust-database-query");
        var path = Assert.Single(scan.SecurityPaths!, p => p.SinkEvidenceId == query.Id);
        Assert.Equal(request.Id, path.SourceEvidenceId);
        Assert.Equal("storage/db/queries.rs", query.Location.Path);
    }

    [Fact]
    public void RelatesLengthPublicationToItsOwnWriteAndPreservesPartialChunkQuestions()
    {
        using var repo = new TestRepository();
        repo.Write("reader.rs", """
            fn leading(chunk: &[u8]) -> u8 { chunk[3] }
            fn last(chunk: &[u8]) -> u8 { chunk[3] }
            pub fn read(data: &[u8]) {
                for chunk in data.chunks_exact(4) { leading(chunk); }
                for chunk in data.chunks(4) { last(chunk); }
            }

            pub fn copy(input: &[u8]) -> Vec<u8> {
                let length = input.len();
                let mut result = Vec::<u8>::with_capacity(length);
                unsafe {
                    std::ptr::copy_nonoverlapping(input.as_ptr(), result.as_mut_ptr(), length);
                    result.set_len(length);
                }
                result
            }
            """);

        var scan = ScanReport.Read(repo.Repository, false, 1, null, includeReviewQuestions: true);
        var evidence = scan["evidence"]!.AsArray().OfType<JsonObject>().ToArray();
        var parser = Assert.Single(evidence, e => (string?)e["rule_id"] == "rust-input-slice-boundary-review");
        Assert.Equal("last", (string?)parser["enclosing_symbol"]);
        Assert.Contains(".chunks(4)", (string?)parser["captures"]?["chunk_iterator_00"]?["text"]);
        var publication = Assert.Single(evidence, e => (string?)e["rule_id"] == "rust-buffer-initialized-prefix-review-marker");
        Assert.Contains("copy_nonoverlapping", (string?)publication["captures"]?["initialization_effect"]?["text"]);
        Assert.Equal("length", (string?)publication["captures"]?["published_extent"]?["text"]);
    }

    [Fact]
    public void KeepsSharedStateGuardAndPersistenceOnTheSameSourceOwnedRow()
    {
        using var repo = new TestRepository();
        repo.Write("Cargo.toml", "[package]\nname = \"meters\"\n");
        repo.Write("src/lib.rs", """
            mod storage;
            use crate::storage::Meter;

            fn reserve() {
                let mut row = Meter::lookup().unwrap();
                if row.used >= row.limit { return; }
                row.used += 1;
                row.persist(&conn);
            }
            fn unrelated() {
                let mut row = Meter::lookup().unwrap();
                let mut other = Meter::lookup().unwrap();
                if other.used >= other.limit { return; }
                row.used += 1;
                row.persist(&conn);
            }
            """);
        repo.Write("src/storage.rs", """
            pub struct Meter { pub used: usize, pub limit: usize }
            impl Meter {
                pub fn lookup() -> Option<Self> {
                    local_store! { meters::table.filter(meters::id.eq(7)).first::<Meter>(conn).ok() }
                }
                pub fn persist(&mut self, conn: &mut Connection) {
                    local_store! { diesel::update(meters::table).set(self).execute(conn) }
                }
            }
            """);

        var scan = ScanReport.Read(repo.Repository, false, 4, null, includeReviewQuestions: true);
        var evidence = Assert.Single(scan["evidence"]!.AsArray().OfType<JsonObject>(),
            e => (string?)e["rule_id"] == "rust-shared-state-limit-review-marker");
        Assert.Equal("reserve", (string?)evidence["enclosing_symbol"]);
        Assert.Equal("src/storage.rs", (string?)evidence["captures"]?["persistence_definition"]?["location"]?["path"]);
    }

    [Fact]
    public void DeliversMacroBackedRowUpdatesWithSourceOwnedReviewContext()
    {
        using var repo = new TestRepository();
        repo.Write("Cargo.toml", "[package]\nname = \"metering\"\n");
        repo.Write("src/request.rs", """
            pub struct Request { pub user_id: u64 }
            impl Request {
                pub fn can_reserve(&self) -> bool { self.user_id > 0 }
            }
            """);
        repo.Write("src/lib.rs", """
            mod storage;
            mod request;
            use storage::{Counter, Connection};
            use request::Request;

            fn reserve(request: Request, conn: &mut Connection) {
                if !request.can_reserve() { return; }
                let mut row = Counter::load(conn).unwrap();
                if row.used >= row.limit { return; }
                row.used += 1;
                row.commit(conn);
            }
            """);
        const string storage = """
            macro_rules! save { ($expr:expr) => {{ let _guard = guard(); $expr }} }
            pub struct Connection;
            pub struct Counter { pub used: u64, pub limit: u64 }
            impl Counter {
                pub fn load(conn: &mut Connection) -> Option<Self> {
                    counters::table.first::<Self>(conn).ok()
                }
                pub fn commit(&mut self, conn: &mut Connection) {
                    save!(diesel::update(counters::table).set(self).execute(conn));
                }
            }
            """;
        repo.Write("src/storage.rs", storage);

        const string marker = "rust-shared-state-limit-review-marker";
        var job = Assert.Single(repo.Reviews()["observation_reviews"]!.AsArray().OfType<JsonObject>(),
            item => item["evidence"]!.AsArray().Any(e => (string?)e?["rule_id"] == marker));
        var evidence = Assert.Single(job["evidence"]!.AsArray().OfType<JsonObject>(), e => (string?)e["rule_id"] == marker);
        Assert.Contains(evidence["tags"]!.AsArray(), tag => (string?)tag == "macro-persistence-semantics-unresolved");
        var facts = job["facts"]!.AsArray().OfType<JsonObject>().ToArray();
        Assert.Contains(facts, fact => (string?)fact["location"]?["path"] == "src/storage.rs" &&
            ((string?)fact["excerpt"])?.Contains("macro_rules! save", StringComparison.Ordinal) == true);
        Assert.Contains(facts, fact => (string?)fact["location"]?["path"] == "src/request.rs" &&
            ((string?)fact["excerpt"])?.Contains("fn can_reserve", StringComparison.Ordinal) == true);

        foreach (string unrelated in new[]
        {
            storage.Replace("update(counters::table)", "update(other::table)", StringComparison.Ordinal),
            storage.Replace("save!(diesel", "#[cfg(any())] save!(diesel", StringComparison.Ordinal),
            "mod diesel {}\n" + storage
        })
        {
            repo.Write("src/storage.rs", unrelated);
            var scan = ScanReport.Read(repo.Repository, false, 1, null, includeReviewQuestions: true);
            Assert.DoesNotContain(scan["evidence"]!.AsArray(), e => (string?)e?["rule_id"] == marker);
        }
    }

    [Fact]
    public void BindsRenewalToAConsumerOfTheSameClaimsType()
    {
        using var repo = new TestRepository();
        repo.Write("Cargo.toml", "[package]\nname = \"accounts\"\n");
        repo.Write("src/lib.rs", """
            mod authority;
            use authority::{Session, Grant};
            use rocket::form::Form;

            fn exchange(form: Form<Grant>) -> Option<String> {
                let grant = form.into_inner();
                match grant.kind.as_str() {
                    "refresh_token" => renew(grant),
                    _ => None,
                }
            }
            fn renew(grant: Grant) -> Option<String> {
                let mut record = Session::lookup(&grant.refresh_token)?;
                let issued = record.issue();
                Some(issued)
            }
            """);
        repo.Write("src/authority.rs", """
            use rocket::request::FromRequest;
            pub struct Grant { pub kind: String, pub refresh_token: String }
            pub struct Session { account: String }
            pub struct Claims { subject: String }
            struct Authenticated;

            impl Session {
                pub fn lookup(secret: &str) -> Option<Self> {
                    store! { sessions::table.filter(sessions::secret.eq(secret)).first::<Session>(conn).ok() }
                }
                pub fn issue(&mut self) -> String {
                    let claims = Claims { subject: self.account.clone() };
                    jsonwebtoken::encode(&HEADER, &claims, &KEY).expect("encode")
                }
            }
            fn verify(token: &str) -> Result<Claims, Error> {
                jsonwebtoken::decode::<Claims>(token, &KEY, &VALIDATION).map(|data| data.claims)
            }
            impl<'r> FromRequest<'r> for Authenticated {
                fn from_request(req: &Request) -> Outcome<Self, Error> {
                    let claims = verify(req.credential());
                    authorize(claims)
                }
            }
            """);

        var scan = ScanReport.Read(repo.Repository, false, 4, null, includeReviewQuestions: true);
        var marker = Assert.Single(scan["evidence"]!.AsArray().OfType<JsonObject>(),
            e => (string?)e["rule_id"] == "rust-credential-renewal-review-marker");
        Assert.Equal("renew", (string?)marker["enclosing_symbol"]);
        Assert.Equal("src/authority.rs", (string?)marker["captures"]?["token_validator_definition"]?["location"]?["path"]);
    }


    [Fact]
    public void ResolvesTraitBackedLengthPublicationFromADroppedCarrier()
    {
        using var repo = new TestRepository();
        repo.Write("writer.rs", """
            trait Storage {
                unsafe fn expose(&mut self, length: usize);
            }
            impl Storage for Vec<u8> {
                unsafe fn expose(&mut self, length: usize) { self.set_len(length); }
            }
            struct Writer<'a, B: Storage> { storage: &'a mut B, length: usize }
            struct Handle<'a, 'b, B: Storage> { owner: &'a mut Writer<'b, B>, published: usize }

            impl<'a, B: Storage> Writer<'a, B> {
                fn handle<'b>(&'b mut self) -> Handle<'b, 'a, B> {
                    let published = self.length;
                    Handle { owner: self, published }
                }
                unsafe fn finish(&mut self, length: usize) { self.storage.expose(length); }
            }
            impl<'a, 'b, B: Storage> Drop for Handle<'a, 'b, B> {
                fn drop(&mut self) { unsafe { self.owner.finish(self.published); } }
            }

            pub fn complete<B: Storage>(writer: &mut Writer<'_, B>) { let _guard = writer.handle(); }
            pub fn skip<B: Storage>(writer: &mut Writer<'_, B>) { std::mem::forget(writer.handle()); }
            """);

        var scan = ScanReport.Read(repo.Repository, false, 1, null, includeReviewQuestions: true);
        var publication = Assert.Single(scan["evidence"]!.AsArray().OfType<JsonObject>(),
            e => (string?)e["rule_id"] == "rust-buffer-initialized-prefix-review-marker");
        Assert.Equal("complete", (string?)publication["enclosing_symbol"]);
        Assert.Equal("self.set_len(length)", (string?)publication["captures"]?["length_effect"]?["text"]);
        Assert.Contains("self.owner.finish", (string?)publication["captures"]?["carrier_destructor"]?["text"]);
    }

}
