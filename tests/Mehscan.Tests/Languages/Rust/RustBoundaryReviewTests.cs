using System.Text.Json.Nodes;
using Mehscan.Testing;

namespace Mehscan.Rust.Tests;

public sealed class RustBoundaryReviewTests
{
    [Fact]
    public void TracksDecodedAllocationThroughAFieldAliasAndRejectsOverwrittenHeaders()
    {
        using var repo = new TestRepository();
        repo.Write("Cargo.toml", "[package]\nname = \"frames\"\nversion = \"0.1.0\"\n");
        repo.Write("src/lib.rs", """
            mod storage;
            use storage::FrameBytes;
            use std::io::{self, Read};
            struct Frames { pending: FrameBytes }

            impl Frames {
                fn reserve(&mut self, reader: &mut impl Read) -> io::Result<()> {
                    let mut header = [0; 4];
                    reader.read_exact(&mut header)?;
                    let length = u32::from_ne_bytes(header);
                    if length > 4096 { return Err(io::Error::other("size")); }
                    self.pending.resize(length as usize, 0);
                    Ok(())
                }

                fn replaced(&mut self, reader: &mut impl Read) -> io::Result<()> {
                    let mut header = [0; 4];
                    reader.read_exact(&mut header)?;
                    header[1] = 0;
                    let length = u32::from_ne_bytes(header);
                    self.pending.resize(length as usize, 0);
                    Ok(())
                }
            }

            async fn queued(frames: &Frames) -> Vec<u8> { frames.pending.clone() }
            async fn mirror(frames: &Frames) {
                let batch = queued(frames).await;
                let _: Vec<u8> = Vec::with_capacity(batch.len());
            }
            async fn mirror_with_header(frames: &Frames) {
                let batch = queued(frames).await;
                let _: Vec<u8> = Vec::with_capacity(batch.len() + 1);
            }
            """);
        repo.Write("src/storage.rs", "pub type FrameBytes = std::vec::Vec<u8>;");

        var evidence = ReviewEvidence(repo);
        var allocations = evidence.Where(e => Rule(e) == "rust-allocation-extent-review").ToArray();
        Assert.Equal(["reserve", "mirror_with_header"], allocations.Select(Symbol));
        var allocation = allocations[0];
        Assert.Equal("reader.read_exact(&mut header)", Capture(allocation, "read_fill"));
        Assert.Equal("u32::from_ne_bytes(header)", Capture(allocation, "decoded_length"));
        Assert.Equal("length > 4096", Capture(allocation, "allocation_guard"));
    }

    [Fact]
    public void KeepsVectorLayoutAndOwnershipReviewsIndependent()
    {
        using var repo = new TestRepository();
        repo.Write("src/lib.rs", """
            use std::mem::forget as transfer;
            pub fn retyped(mut words: Vec<u32>) -> Vec<u8> {
                let pointer = words.as_mut_ptr();
                let size = words.len() * 4;
                let capacity = words.capacity() * 4;
                transfer(words);
                unsafe { Vec::from_raw_parts(pointer.cast(), size, capacity) }
            }
            pub unsafe fn held(mut bytes: Vec<u8>) -> Vec<u8> {
                Vec::from_raw_parts(bytes.as_mut_ptr(), bytes.len(), bytes.capacity())
            }
            """);

        var evidence = ReviewEvidence(repo);
        Assert.Single(evidence, e => Symbol(e) == "retyped" && Rule(e) == "rust-vector-metadata-review");
        Assert.Single(evidence, e => Symbol(e) == "retyped" && Rule(e) == "rust-vector-layout-review");
        var ownership = Assert.Single(evidence, e => Rule(e) == "rust-vector-ownership-review");
        Assert.Equal("held", Symbol(ownership));
        Assert.Equal("bytes.as_mut_ptr()", Capture(ownership, "pointer_acquisition"));
    }

    [Fact]
    public void ResolvesMiddlewareClientsAndKeepsConstantBranchEvidenceSerializable()
    {
        using var repo = new TestRepository();
        using var output = new TestRepository();
        repo.Write("http.rs", """
            use reqwest_middleware::ClientWithMiddleware as Transport;
            struct Client { http: Transport }
            impl Client {
                async fn fetch(&self, url: &str) {
                    if false { self.http.get(url).send().await; }
                    self.http.get(url).send().await;
                }

                async fn shadow<Transport>(http: &Transport, url: &str) {
                    http.get(url).send().await;
                }
            }
            """);

        var dispatches = ReviewEvidence(repo).Where(e => Rule(e) == "rust-reqwest-request-dispatch").ToArray();
        Assert.Equal(2, dispatches.Length);
        Assert.All(dispatches, e => Assert.Equal("fetch", Symbol(e)));
        Assert.Contains(dispatches, e => (string?)e["context"]?["reachability"]?["reason"] == "condition_always_false");
        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(repo.Root, inventory, false, null, null, null, out _);
        Assert.Equal(2, ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive"))["entries"]!.AsArray()
            .Count(e => e?["rule_id"]?.GetValue<string>() == "rust-reqwest-request-dispatch"));
    }

    [Fact]
    public void ClosesPrivateParserOnlyWhenTheIteratorBoundsTheSameChunk()
    {
        using var repo = new TestRepository();
        repo.Write("packet.rs", """
            fn confirmed(packet: &[u8]) -> u8 { packet[3] }
            fn unrelated(packet: &[u8]) -> u8 { packet[3] }
            pub fn confirmed_records(data: &[u8]) -> Vec<u8> {
                data.chunks(5).filter(|chunk| chunk.len() >= 4).map(|chunk| confirmed(chunk)).collect()
            }
            pub fn unrelated_records(data: &[u8]) -> Vec<u8> {
                data.chunks(5).filter(|_chunk| data.len() >= 4).map(|chunk| unrelated(chunk)).collect()
            }
            """);

        var boundary = Assert.Single(ReviewEvidence(repo), e => Rule(e) == "rust-input-slice-boundary-review");
        Assert.Equal("unrelated", Symbol(boundary));
    }

    [Fact]
    public void UnsafeThreadTransferReviewNamesItsConcreteImplementationType()
    {
        using var repo = new TestRepository();
        using var output = new TestRepository();
        repo.Write("src/lib.rs", """
            pub struct Queue<T> { pub pending: T }
            unsafe impl<T: Send> Send for Queue<T> {}
            """);

        string inventory = Path.Combine(output.Root, "inventory");
        ReviewBundles.CreateInventory(repo.Root, inventory, false, null, null, null, out _);
        var entries = ReviewBundles.InventoryList(inventory, new(Selection: "comprehensive"))["entries"]!.AsArray();
        var implementation = Assert.Single(entries, e => (string?)e?["rule_id"] == "rust-thread-safety-implementation-review");
        Assert.Equal("Queue<T>", (string?)implementation?["symbol"]);
    }

    private static JsonObject[] ReviewEvidence(TestRepository repo) =>
        ScanReport.Read(repo.Repository, false, 2, null, includeReviewQuestions: true)["evidence"]!.AsArray().OfType<JsonObject>().ToArray();

    private static string? Rule(JsonObject evidence) => (string?)evidence["rule_id"];
    private static string? Symbol(JsonObject evidence) => (string?)evidence["enclosing_symbol"];
    private static string? Capture(JsonObject evidence, string name) => (string?)evidence["captures"]?[name]?["text"];
}
