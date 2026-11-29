using System.Text.Json.Nodes;

namespace Mehscan;

internal static partial class ReviewBundles
{
    private sealed partial class JobRenderer
    {
        private readonly record struct RustReviewContract(string Relationship, string Title, string Question);

        private bool RustObservationFacts(List<JsonObject> facts, JsonObject anchor)
        {
            bool limited = QueryProducerFacts(facts, anchor);
            if (V(anchor, "rule_id") != RustDocument.SharedStateRule || anchor["captures"] is not JsonObject captures) return limited;
            foreach (string role in new[]
            {
                "state_model_definition", "state_load_definition", "persistence_definition",
                "rust_context_persistence_macro_definition", "rust_context_identity_type_definition", "rust_context_identity_guard_definition"
            })
            {
                if (captures[role] is not {} capture || !input.Files.ContainsKey(EvidencePath(capture))) continue;
                facts.Add(SourceFact("rust_dependency_definition_context", GroupSymbol(anchor), capture["location"]!,
                    Start(capture), End(capture), V(anchor, "id"), "mehscan Rust source-owned definition 1", ref limited, margin: 0));
            }
            return limited;
        }

        private static RustReviewContract? RustBoundaryContract(JsonObject evidence)
        {
            string rule = V(evidence, "rule_id");
            if (!rule.StartsWith("rust-", StringComparison.Ordinal) || RustBoundaryQuestion(evidence) is not {} question) return null;
            var (relationship, title) = rule switch
            {
                "rust-http-framing-forward-review" => ("http_framing", "Review HTTP framing before forwarding"),
                "rust-default-credential-header-review" => ("credential_header_policy", "Review default credential header destinations"),
                "rust-jwt-verification-policy-review" => ("jwt_verification_policy", "Review consumed token verification policy"),
                "rust-generated-credential-output-review" => ("credential_output", "Review generated credential output"),
                "rust-capacity-reuse-overflow-review" => ("capacity_reuse", "Review offset-adjusted capacity reuse"),
                "rust-decoder-back-reference-review" => ("decoder_back_reference", "Review decoder reads from output history"),
                "rust-allocation-extent-arithmetic-review" => ("extent_arithmetic", "Review allocation extent arithmetic"),
                "rust-input-chain-growth-review" => ("input_chain_growth", "Review parser traversal and cumulative growth"),
                "rust-panic-cleanup-helper-review" or "rust-panic-cleanup-metadata-review" => ("panic_cleanup", "Review metadata across element destruction"),
                "rust-thread-safety-implementation-review" => ("thread_safety", "Review unsafe thread-transfer contract"),
                "rust-buffer-initialized-prefix-review-marker" => ("buffer_initialized_prefix", "Review initialized storage before publishing length"),
                "rust-shared-state-limit-review-marker" => ("shared_state_limit", "Review shared-state limit enforcement"),
                "rust-credential-renewal-review-marker" => ("credential_renewal", "Review credential renewal and revocation"),
                _ => V(evidence, "capability") switch
                {
                    "rust_allocation_review" => ("allocation_extent", "Review caller-influenced allocation extent"),
                    "rust_archive_extraction_review" => ("archive_extraction", "Review archive extraction boundary"),
                    "rust_parser_resource_review" => ("input_parser_resource", "Review input-backed parser panic boundary"),
                    "rust_raw_memory_review" => ("raw_memory_invariant", RustMemoryTitle(rule)),
                    _ => ("", "")
                }
            };
            return relationship.Length == 0 ? null : new($"bounded_rust_{relationship}_review", title, question);
        }

        private static string RustMemoryTitle(string rule) => rule switch
        {
            "rust-unchecked-index-review" => "Review unchecked indexing boundary",
            "rust-vector-length-publication-review" => "Review vector length publication",
            "rust-pointer-offset-review" => "Review raw pointer offset",
            "rust-assume-initialized-review" => "Review initialization assertion",
            "rust-transmute-representation-review" => "Review representation conversion",
            "rust-vector-metadata-review" => "Review reconstructed vector metadata",
            "rust-vector-ownership-review" => "Review vector ownership handoff",
            "rust-vector-layout-review" => "Review raw vector allocation layout",
            "rust-raw-copy-range-review" => "Review raw copy ranges",
            "rust-owned-buffer-copy-review" => "Review bitwise ownership transfer",
            _ => "Review safe raw-memory boundary"
        };

        private static string? RustBoundaryQuestion(JsonObject evidence) => V(evidence, "rule_id") switch
        {
            "rust-thread-safety-implementation-review" =>
                "Which exact bounds, storage invariants and synchronization establish that this owner may be sent or shared across threads? Include the captured trait and all relevant field types.",
            "rust-panic-cleanup-metadata-review" or "rust-panic-cleanup-helper-review" =>
                "If the captured element destructor unwinds, which elements will the owner still consider live? Verify metadata update order and the owner's cleanup behavior.",
            "rust-default-credential-header-review" =>
                "Which destinations, redirect policies and request overrides can receive the captured default credential header?",
            "rust-http-framing-forward-review" =>
                "Which framing decision and rejection checks apply before these bytes reach the next peer? Verify that the captured header reads describe the same request.",
            "rust-generated-credential-output-review" =>
                "Can this output expose an active credential to a different audience? Verify the output destination and whether it receives the complete generated token.",
            "rust-shared-state-limit-review-marker" =>
                "Can concurrent requests pass the captured limit check against the same state? Verify the exact conditional write, lock, or transaction that makes the check and update atomic.",
            "rust-credential-renewal-review-marker" =>
                "Which current account or session state constrains the captured credential renewal, and which accepting consumer verifies that state? Check revocation and the exact subject binding.",
            "rust-buffer-initialized-prefix-review-marker" =>
                "What initialized prefix does the captured producer establish before publishing the new length? Check the same allocation, element size, count, capacity and intervening mutation.",
            "rust-input-chain-growth-review" =>
                "Which input and cursor checks bound this traversal and its repeated growth? Verify termination, progress and the allocation budget.",
            "rust-vector-layout-review" =>
                "Do the original and reconstructed element types preserve allocation size and alignment, and are the exposed bytes initialized and valid?",
            "rust-raw-copy-range-review" =>
                "Do both storage ranges cover the copied element count, and do alignment, initialization and overlap meet the exact copy operation's requirements?",
            "rust-owned-buffer-copy-review" =>
                "Which owners can destroy the copied values? Check the source, destination cleanup, element bounds and ownership transfer.",
            "rust-decoder-back-reference-review" =>
                "Do the decoded distance, initialized output prefix and usable dictionary define a valid copy range before writing the output?",
            "rust-jwt-verification-policy-review" =>
                "Which trust boundary authenticates the exact token before this decode uses the captured validation object? Inspect the effective signature verification, issuer and audience checks.",
            _ => V(evidence, "capability") switch
            {
                "rust_allocation_review" =>
                    "Can an external caller influence the captured extent, and what limit rejects oversized input before the allocation? Include conversion, arithmetic, and aggregate allocation costs.",
                "rust_archive_extraction_review" =>
                    "Which archive-controlled path or link can reach the captured destination, and which executable checks constrain it to the intended extraction root?",
                "rust_parser_resource_review" =>
                    "Which caller or local guard establishes the required input extent for this exact indexing or unwrap operation? Include truncated input and the process's panic behavior.",
                "rust_raw_memory_review" =>
                    "Which owner and caller invariants establish the exact operation's safety? Inspect the applicable layout, alignment, initialized extent, lifetime and aliasing requirements.",
                _ => null
            }
        };
    }
}
